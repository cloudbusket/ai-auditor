package checks

import (
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func awsTestInventory(status cloud.CoverageStatus) cloud.Inventory {
	return cloud.Inventory{
		Provider:  cloud.ProviderAWS,
		AccountID: "123456789012",
		Coverage: []cloud.Coverage{
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_instances",
				Status:   status,
			},
		},
	}
}

func awsEBSTestInventory(encrypted any, includeEncryption bool) cloud.Inventory {
	properties := map[string]any{
		"size_gib":    int32(30),
		"volume_type": "gp3",
		"state":       "in-use",
		"kms_key_id":  "",
		"snapshot_id": "snap-0123456789abcdef0",
		"attachments": []map[string]any{{"instance_id": "i-0123456789abcdef0", "state": "attached"}},
	}

	if includeEncryption {
		properties["encrypted"] = encrypted
	}

	return cloud.Inventory{
		Provider:  cloud.ProviderAWS,
		AccountID: "123456789012",
		Resources: []cloud.Resource{
			{
				ID:         "vol-0123456789abcdef0",
				Name:       "test-volume",
				Type:       "aws.ec2.volume",
				Provider:   cloud.ProviderAWS,
				Region:     "eu-north-1",
				Zone:       "eu-north-1b",
				Properties: properties,
			},
		},
		Coverage: []cloud.Coverage{
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_volumes",
				Status:   cloud.CoverageCompleted,
			},
		},
	}
}

func TestRunAWSChecksUnencryptedEBSVolume(t *testing.T) {
	inv := awsEBSTestInventory(false, true)

	// Network discovery is deliberately incomplete. EBS must still run.
	inv.Coverage = append(inv.Coverage, cloud.Coverage{
		Provider: cloud.ProviderAWS,
		Category: "ec2_instances",
		Status:   cloud.CoveragePermissionDenied,
	})

	report := NewReport()
	RunAWSChecks(&report, inv)

	if got := countAWSFinding(report, "AWS003"); got != 1 {
		t.Fatalf("expected one AWS003 finding despite incomplete network coverage; got %d: %+v",
			got, report.Findings)
	}

	var finding *Finding
	for i := range report.Findings {
		if report.Findings[i].ID == "AWS003" {
			finding = &report.Findings[i]
			break
		}
	}

	if finding == nil {
		t.Fatal("AWS003 finding not found")
	}

	if finding.Category != "storage_security" {
		t.Errorf("unexpected category: %q", finding.Category)
	}
	if finding.Asset != "vol-0123456789abcdef0" {
		t.Errorf("unexpected asset: %q", finding.Asset)
	}
	if finding.Status != StatusWarning || finding.Severity != "high" {
		t.Errorf("unexpected status/severity: %q/%q", finding.Status, finding.Severity)
	}
	if finding.Fingerprint == "" {
		t.Error("expected stable fingerprint")
	}
	if finding.Evidence["encrypted"] != false {
		t.Errorf("expected explicit unencrypted evidence, got %#v", finding.Evidence["encrypted"])
	}
	if finding.Evidence["account_id"] != "123456789012" {
		t.Errorf("unexpected account evidence: %#v", finding.Evidence["account_id"])
	}
	if finding.Evidence["region"] != "eu-north-1" {
		t.Errorf("unexpected region evidence: %#v", finding.Evidence["region"])
	}
	if finding.Evidence["encryption_evidence_source"] != "DescribeVolumes" {
		t.Errorf("unexpected encryption evidence source: %#v",
			finding.Evidence["encryption_evidence_source"])
	}
	if report.Summary.Warnings != 1 {
		t.Errorf("expected one warning, got %d", report.Summary.Warnings)
	}
}

func TestRunAWSChecksUnencryptedEBSDuplicateIdentityFailsClosed(t *testing.T) {
	inv := awsEBSTestInventory(false, true)

	duplicate := inv.Resources[0]
	duplicate.Properties = map[string]any{
		"encrypted": true,
	}
	inv.Resources = append(inv.Resources, duplicate)

	report := NewReport()
	RunAWSChecks(&report, inv)

	if got := countAWSFinding(report, "AWS003"); got != 0 {
		t.Errorf("expected duplicate volume identity to fail closed, got %d", got)
	}
}

func TestRunAWSChecksEBSUnknownAndEncryptedStates(t *testing.T) {
	tests := []struct {
		name            string
		encrypted       any
		includeProperty bool
		wantFinding     bool
	}{
		{name: "encrypted", encrypted: true, includeProperty: true},
		{name: "unencrypted", encrypted: false, includeProperty: true, wantFinding: true},
		{name: "missing encryption property"},
		{name: "nil encryption", encrypted: nil, includeProperty: true},
		{name: "invalid encryption type", encrypted: "false", includeProperty: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsEBSTestInventory(tt.encrypted, tt.includeProperty)
			report := NewReport()

			RunAWSChecks(&report, inv)

			want := 0
			if tt.wantFinding {
				want = 1
			}
			if got := countAWSFinding(report, "AWS003"); got != want {
				t.Errorf("expected %d AWS003 findings, got %d: %+v",
					want, got, report.Findings)
			}
		})
	}
}

func TestRunAWSChecksEBSRequiresCompleteCoverage(t *testing.T) {
	tests := []struct {
		name   string
		status cloud.CoverageStatus
	}{
		{name: "partial", status: cloud.CoveragePartial},
		{name: "permission denied", status: cloud.CoveragePermissionDenied},
		{name: "API disabled", status: cloud.CoverageAPIDisabled},
		{name: "not configured", status: cloud.CoverageNotConfigured},
		{name: "error", status: cloud.CoverageError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsEBSTestInventory(false, true)
			inv.Coverage[0].Status = tt.status

			report := NewReport()
			RunAWSChecks(&report, inv)

			if got := countAWSFinding(report, "AWS003"); got != 0 {
				t.Errorf("expected no AWS003 finding with %s coverage, got %d",
					tt.status, got)
			}
		})
	}

	t.Run("missing coverage", func(t *testing.T) {
		inv := awsEBSTestInventory(false, true)
		inv.Coverage = nil

		report := NewReport()
		RunAWSChecks(&report, inv)

		if got := countAWSFinding(report, "AWS003"); got != 0 {
			t.Errorf("expected no AWS003 finding without coverage, got %d", got)
		}
	})
}

func TestRunAWSChecksEBSFingerprintStabilityAndScope(t *testing.T) {
	firstInventory := awsEBSTestInventory(false, true)
	secondInventory := awsEBSTestInventory(false, true)

	// Mutable measurements must not change finding identity.
	secondInventory.Resources[0].Properties["size_gib"] = int32(100)
	secondInventory.Resources[0].Properties["state"] = "available"

	firstReport := NewReport()
	secondReport := NewReport()
	RunAWSChecks(&firstReport, firstInventory)
	RunAWSChecks(&secondReport, secondInventory)

	if countAWSFinding(firstReport, "AWS003") != 1 ||
		countAWSFinding(secondReport, "AWS003") != 1 {
		t.Fatal("expected one AWS003 finding in both reports")
	}

	first := firstReport.Findings[0]
	second := secondReport.Findings[0]
	if first.Fingerprint != second.Fingerprint {
		t.Errorf("fingerprint changed with mutable evidence: %q != %q",
			first.Fingerprint, second.Fingerprint)
	}

	otherAccount := awsEBSTestInventory(false, true)
	otherAccount.AccountID = "210987654321"

	otherRegion := awsEBSTestInventory(false, true)
	otherRegion.Resources[0].Region = "us-east-1"

	accountReport := NewReport()
	regionReport := NewReport()
	RunAWSChecks(&accountReport, otherAccount)
	RunAWSChecks(&regionReport, otherRegion)

	if accountReport.Findings[0].Fingerprint == first.Fingerprint {
		t.Error("expected account change to alter fingerprint")
	}
	if regionReport.Findings[0].Fingerprint == first.Fingerprint {
		t.Error("expected region change to alter fingerprint")
	}
}

func TestRunAWSChecksUnattachedEBSVolume(t *testing.T) {
	inv := awsEBSTestInventory(true, true)
	properties := inv.Resources[0].Properties
	properties["state"] = "available"
	properties["availability_zone"] = "eu-north-1b"
	properties["create_time"] = "2026-12-01T10:00:00Z"

	report := NewReport()
	RunAWSChecks(&report, inv)

	if got := countAWSFinding(report, "AWS004"); got != 1 {
		t.Fatalf("expected one AWS004 finding, got %d: %+v", got, report.Findings)
	}

	var finding *Finding
	for i := range report.Findings {
		if report.Findings[i].ID == "AWS004" {
			finding = &report.Findings[i]
			break
		}
	}
	if finding == nil {
		t.Fatal("AWS004 finding not found")
	}

	if finding.Category != "storage_cost" {
		t.Errorf("unexpected category: %q", finding.Category)
	}
	if finding.Severity != "low" || finding.Status != StatusWarning {
		t.Errorf("unexpected status/severity: %q/%q", finding.Status, finding.Severity)
	}
	if finding.Asset != "vol-0123456789abcdef0" {
		t.Errorf("unexpected asset: %q", finding.Asset)
	}
	if finding.Fingerprint == "" {
		t.Error("expected stable fingerprint")
	}
	if finding.Evidence["state"] != "available" {
		t.Errorf("unexpected state evidence: %#v", finding.Evidence["state"])
	}
	if finding.Evidence["availability_zone"] != "eu-north-1b" {
		t.Errorf("unexpected AZ evidence: %#v", finding.Evidence["availability_zone"])
	}
	if finding.Evidence["size_gib"] != int32(30) {
		t.Errorf("unexpected size evidence: %#v", finding.Evidence["size_gib"])
	}
	if finding.Evidence["evidence_source"] != "DescribeVolumes" {
		t.Errorf("unexpected evidence source: %#v", finding.Evidence["evidence_source"])
	}
	if countAWSFinding(report, "AWS003") != 0 {
		t.Error("encrypted unattached volume must not produce AWS003")
	}
}

func TestRunAWSChecksUnattachedEBSRequiresExplicitAvailableState(t *testing.T) {
	tests := []struct {
		name      string
		state     any
		wantCount int
	}{
		{name: "available", state: "available", wantCount: 1},
		{name: "in use", state: "in-use"},
		{name: "creating", state: "creating"},
		{name: "deleting", state: "deleting"},
		{name: "deleted", state: "deleted"},
		{name: "empty", state: ""},
		{name: "missing"},
		{name: "nil", state: nil},
		{name: "invalid type", state: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsEBSTestInventory(true, true)
			if tt.name == "missing" {
				delete(inv.Resources[0].Properties, "state")
			} else {
				inv.Resources[0].Properties["state"] = tt.state
			}

			report := NewReport()
			RunAWSChecks(&report, inv)

			if got := countAWSFinding(report, "AWS004"); got != tt.wantCount {
				t.Errorf("expected %d AWS004 findings, got %d",
					tt.wantCount, got)
			}
		})
	}
}

func TestRunAWSChecksUnattachedEBSRequiresCompleteCoverage(t *testing.T) {
	statuses := []cloud.CoverageStatus{
		cloud.CoveragePartial,
		cloud.CoveragePermissionDenied,
		cloud.CoverageAPIDisabled,
		cloud.CoverageNotConfigured,
		cloud.CoverageError,
	}

	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			inv := awsEBSTestInventory(true, true)
			inv.Resources[0].Properties["state"] = "available"
			inv.Coverage[0].Status = status

			report := NewReport()
			RunAWSChecks(&report, inv)

			if got := countAWSFinding(report, "AWS004"); got != 0 {
				t.Errorf("expected no AWS004 with %s coverage, got %d",
					status, got)
			}
		})
	}

	t.Run("missing coverage", func(t *testing.T) {
		inv := awsEBSTestInventory(true, true)
		inv.Resources[0].Properties["state"] = "available"
		inv.Coverage = nil

		report := NewReport()
		RunAWSChecks(&report, inv)

		if got := countAWSFinding(report, "AWS004"); got != 0 {
			t.Errorf("expected no AWS004 without coverage, got %d", got)
		}
	})
}

func TestRunAWSChecksUnattachedEBSDuplicateIdentityFailsClosed(t *testing.T) {
	inv := awsEBSTestInventory(true, true)
	inv.Resources[0].Properties["state"] = "available"

	duplicate := inv.Resources[0]
	duplicate.Properties = map[string]any{
		"state": "in-use",
	}
	inv.Resources = append(inv.Resources, duplicate)

	report := NewReport()
	RunAWSChecks(&report, inv)

	if got := countAWSFinding(report, "AWS004"); got != 0 {
		t.Errorf("expected duplicate volume identity to fail closed, got %d", got)
	}
}

func TestRunAWSChecksUnattachedEBSFingerprintStabilityAndScope(t *testing.T) {
	firstInventory := awsEBSTestInventory(true, true)
	firstInventory.Resources[0].Properties["state"] = "available"

	secondInventory := awsEBSTestInventory(true, true)
	secondInventory.Resources[0].Properties["state"] = "available"
	secondInventory.Resources[0].Properties["size_gib"] = int32(100)

	firstReport := NewReport()
	secondReport := NewReport()
	RunAWSChecks(&firstReport, firstInventory)
	RunAWSChecks(&secondReport, secondInventory)

	if countAWSFinding(firstReport, "AWS004") != 1 ||
		countAWSFinding(secondReport, "AWS004") != 1 {
		t.Fatal("expected one AWS004 finding in both reports")
	}

	first := firstReport.Findings[0]
	second := secondReport.Findings[0]
	if first.Fingerprint != second.Fingerprint {
		t.Errorf("fingerprint changed with mutable evidence: %q != %q",
			first.Fingerprint, second.Fingerprint)
	}

	otherAccount := awsEBSTestInventory(true, true)
	otherAccount.Resources[0].Properties["state"] = "available"
	otherAccount.AccountID = "210987654321"

	otherRegion := awsEBSTestInventory(true, true)
	otherRegion.Resources[0].Properties["state"] = "available"
	otherRegion.Resources[0].Region = "us-east-1"

	accountReport := NewReport()
	regionReport := NewReport()
	RunAWSChecks(&accountReport, otherAccount)
	RunAWSChecks(&regionReport, otherRegion)

	if accountReport.Findings[0].Fingerprint == first.Fingerprint {
		t.Error("expected account change to alter fingerprint")
	}
	if regionReport.Findings[0].Fingerprint == first.Fingerprint {
		t.Error("expected region change to alter fingerprint")
	}
}

func TestRunAWSChecksPublicIP(t *testing.T) {
	inv := awsTestInventory(cloud.CoverageCompleted)
	inv.Resources = []cloud.Resource{
		{
			ID:       "i-0123456789abcdef0",
			Name:     "web-server",
			Type:     "aws.ec2.instance",
			Provider: cloud.ProviderAWS,
			Region:   "ap-southeast-2",
			Zone:     "ap-southeast-2a",
			Properties: map[string]any{
				"public_ip":         "203.0.113.10",
				"instance_type":     "t3.small",
				"state":             "running",
				"vpc_id":            "vpc-123",
				"subnet_id":         "subnet-123",
				"security_groups":   []string{"sg-123"},
				"availability_zone": "ap-southeast-2a",
			},
		},
	}

	report := NewReport()
	RunAWSChecks(&report, inv)

	if len(report.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(report.Findings))
	}

	f := report.Findings[0]

	if f.ID != "AWS001" {
		t.Errorf("expected AWS001, got %q", f.ID)
	}
	if f.Source != "aws" {
		t.Errorf("expected source aws, got %q", f.Source)
	}
	if f.Category != "network_exposure" {
		t.Errorf("expected network_exposure, got %q", f.Category)
	}
	if f.Asset != "i-0123456789abcdef0" {
		t.Errorf("unexpected asset: %q", f.Asset)
	}
	if f.Status != StatusWarning {
		t.Errorf("expected warning, got %q", f.Status)
	}
	if f.Severity != "medium" {
		t.Errorf("expected medium severity, got %q", f.Severity)
	}
	if f.Evidence["public_ip"] != "203.0.113.10" {
		t.Errorf("unexpected public IP evidence: %v", f.Evidence["public_ip"])
	}
	if f.Evidence["instance_type"] != "t3.small" {
		t.Errorf("unexpected instance type evidence: %v", f.Evidence["instance_type"])
	}
	if report.Summary.Warnings != 1 {
		t.Errorf("expected 1 warning in summary, got %d", report.Summary.Warnings)
	}
	if report.OverallStatus != StatusWarning {
		t.Errorf("expected overall warning, got %q", report.OverallStatus)
	}
}

func TestRunAWSChecksPrivateInstance(t *testing.T) {
	inv := awsTestInventory(cloud.CoverageCompleted)
	inv.Resources = []cloud.Resource{
		{
			ID:       "i-private",
			Name:     "private-server",
			Type:     "aws.ec2.instance",
			Provider: cloud.ProviderAWS,
			Properties: map[string]any{
				"public_ip":  "",
				"private_ip": "10.0.1.10",
			},
		},
	}

	report := NewReport()
	RunAWSChecks(&report, inv)

	if len(report.Findings) != 0 {
		t.Errorf("expected no findings for private instance, got %+v", report.Findings)
	}
}

func TestRunAWSChecksIgnoresIncompleteCoverage(t *testing.T) {
	tests := []struct {
		name   string
		status cloud.CoverageStatus
	}{
		{"partial", cloud.CoveragePartial},
		{"permission denied", cloud.CoveragePermissionDenied},
		{"API disabled", cloud.CoverageAPIDisabled},
		{"not configured", cloud.CoverageNotConfigured},
		{"error", cloud.CoverageError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsTestInventory(tt.status)
			inv.Resources = []cloud.Resource{
				{
					ID:   "i-public",
					Type: "aws.ec2.instance",
					Properties: map[string]any{
						"public_ip": "203.0.113.10",
					},
				},
			}

			report := NewReport()
			RunAWSChecks(&report, inv)

			if len(report.Findings) != 0 {
				t.Errorf("expected no findings with %s coverage, got %+v",
					tt.status, report.Findings)
			}
		})
	}
}

func TestRunAWSChecksNoDataCoverage(t *testing.T) {
	inv := awsTestInventory(cloud.CoverageNoData)

	report := NewReport()
	RunAWSChecks(&report, inv)

	if len(report.Findings) != 0 {
		t.Errorf("expected no findings for empty inventory, got %+v", report.Findings)
	}
}

func TestRunAWSChecksIgnoresGCPInventory(t *testing.T) {
	inv := awsTestInventory(cloud.CoverageCompleted)
	inv.Provider = cloud.ProviderGCP
	inv.Coverage[0].Provider = cloud.ProviderGCP
	inv.Resources = []cloud.Resource{
		{
			ID:   "gcp-instance",
			Type: "aws.ec2.instance",
			Properties: map[string]any{
				"public_ip": "203.0.113.10",
			},
		},
	}

	report := NewReport()
	RunAWSChecks(&report, inv)

	if len(report.Findings) != 0 {
		t.Errorf("expected AWS checks to ignore GCP inventory, got %+v", report.Findings)
	}
}

func TestRunAWSChecksMissingCoverage(t *testing.T) {
	inv := cloud.Inventory{
		Provider: cloud.ProviderAWS,
		Resources: []cloud.Resource{
			{
				ID:   "i-public",
				Type: "aws.ec2.instance",
				Properties: map[string]any{
					"public_ip": "203.0.113.10",
				},
			},
		},
	}

	report := NewReport()
	RunAWSChecks(&report, inv)

	if len(report.Findings) != 0 {
		t.Errorf("expected no findings without coverage evidence, got %+v", report.Findings)
	}
}

func TestRunAWSChecksNilReport(t *testing.T) {
	inv := awsTestInventory(cloud.CoverageCompleted)
	inv.Resources = []cloud.Resource{
		{
			ID:   "i-public",
			Type: "aws.ec2.instance",
			Properties: map[string]any{
				"public_ip": "203.0.113.10",
			},
		},
	}

	RunAWSChecks(nil, inv)
}
func awsRouteTableResourceForTest(
	id, vpcID string,
	associations []map[string]any,
) cloud.Resource {
	return cloud.Resource{
		ID:       id,
		Type:     "aws.ec2.route_table",
		Provider: cloud.ProviderAWS,
		Properties: map[string]any{
			"vpc_id":       vpcID,
			"associations": associations,
		},
	}
}

func awsRouteTableCoverageInventory() cloud.Inventory {
	return cloud.Inventory{
		Provider: cloud.ProviderAWS,
		Coverage: []cloud.Coverage{
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_route_tables",
				Status:   cloud.CoverageCompleted,
			},
		},
	}
}

func TestResolveAWSEffectiveRouteTable(t *testing.T) {
	tests := []struct {
		name      string
		resources []cloud.Resource
		vpcID     string
		subnetID  string
		coverage  cloud.CoverageStatus
		wantID    string
		wantFound bool
	}{
		{
			name: "explicit subnet association",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-explicit", "vpc-1",
					[]map[string]any{
						{"association_id": "rtbassoc-explicit-1", "subnet_id": "subnet-1", "main": false, "state": "associated"},
					}),
				awsRouteTableResourceForTest("rtb-main", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantID:    "rtb-explicit",
			wantFound: true,
		},
		{
			name: "valid explicit association takes precedence over pending main association",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-explicit", "vpc-1",
					[]map[string]any{
						{"association_id": "rtbassoc-explicit-2", "subnet_id": "subnet-1", "main": false, "state": "associated"},
					}),
				awsRouteTableResourceForTest("rtb-main", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associating"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantID:    "rtb-explicit",
			wantFound: true,
		},

		{
			name: "main table fallback",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-main", "vpc-1",
					[]map[string]any{
						{"association_id": "rtbassoc-main", "subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantID:    "rtb-main",
			wantFound: true,
		},
		{
			name: "pending explicit association",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-pending", "vpc-1",
					[]map[string]any{
						{"subnet_id": "subnet-1", "main": false, "state": "associating"},
					}),
				awsRouteTableResourceForTest("rtb-main", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantFound: false,
		},
		{
			name: "ambiguous explicit associations",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-a", "vpc-1",
					[]map[string]any{
						{"association_id": "rtbassoc-ambiguous-a", "subnet_id": "subnet-1", "main": false, "state": "associated"},
					}),
				awsRouteTableResourceForTest("rtb-b", "vpc-1",
					[]map[string]any{
						{"association_id": "rtbassoc-ambiguous-b", "subnet_id": "subnet-1", "main": false, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantFound: false,
		},
		{
			name: "ambiguous main associations",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-a", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
				awsRouteTableResourceForTest("rtb-b", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantFound: false,
		},
		{
			name: "incomplete coverage",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-main", "vpc-1",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoveragePartial,
			wantFound: false,
		},
		{
			name: "different VPC",
			resources: []cloud.Resource{
				awsRouteTableResourceForTest("rtb-main", "vpc-2",
					[]map[string]any{
						{"subnet_id": "", "main": true, "state": "associated"},
					}),
			},
			vpcID:     "vpc-1",
			subnetID:  "subnet-1",
			coverage:  cloud.CoverageCompleted,
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsRouteTableCoverageInventory()
			inv.Coverage[0].Status = tt.coverage
			inv.Resources = tt.resources

			got, found := resolveAWSEffectiveRouteTable(
				inv, tt.vpcID, tt.subnetID,
			)

			if found != tt.wantFound {
				t.Fatalf("found = %v, want %v", found, tt.wantFound)
			}
			if found && got.ID != tt.wantID {
				t.Errorf("route table ID = %q, want %q", got.ID, tt.wantID)
			}
		})
	}
}
func TestResolveAWSEffectiveRouteTableEvidence(t *testing.T) {
	inv := awsRouteTableCoverageInventory()
	inv.Coverage[0].Status = cloud.CoverageCompleted
	inv.Resources = []cloud.Resource{
		awsRouteTableResourceForTest("rtb-explicit", "vpc-1",
			[]map[string]any{
				{
					"association_id": "rtbassoc-explicit",
					"subnet_id":      "subnet-1",
					"main":           false,
					"state":          "associated",
				},
			}),
		awsRouteTableResourceForTest("rtb-main", "vpc-1",
			[]map[string]any{
				{
					"association_id": "rtbassoc-main",
					"subnet_id":      "",
					"main":           true,
					"state":          "associated",
				},
			}),
	}

	table, association, selection, found :=
		resolveAWSEffectiveRouteTableEvidence(inv, "vpc-1", "subnet-1")

	if !found {
		t.Fatal("expected effective route table evidence to resolve")
	}
	if table.ID != "rtb-explicit" {
		t.Errorf("route table ID = %q, want %q", table.ID, "rtb-explicit")
	}
	if selection != "explicit_subnet" {
		t.Errorf("selection = %q, want %q", selection, "explicit_subnet")
	}
	if got := association["association_id"]; got != "rtbassoc-explicit" {
		t.Errorf("association ID = %#v, want %q", got, "rtbassoc-explicit")
	}
	if got := association["subnet_id"]; got != "subnet-1" {
		t.Errorf("association subnet ID = %#v, want %q", got, "subnet-1")
	}
	if got := association["state"]; got != "associated" {
		t.Errorf("association state = %#v, want %q", got, "associated")
	}
}

func TestAWSRouteTableHasActiveInternetGatewayRoute(t *testing.T) {
	tests := []struct {
		name     string
		resource cloud.Resource
		want     bool
	}{
		{
			name: "active default route to internet gateway",
			resource: cloud.Resource{
				Type:     "aws.ec2.route_table",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"routes": []map[string]any{
						{
							"destination_cidr": "0.0.0.0/0",
							"gateway_id":       "igw-12345678",
							"state":            "active",
						},
					},
				},
			},
			want: true,
		},
		{
			name: "blackhole route",
			resource: cloud.Resource{
				Type:     "aws.ec2.route_table",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"routes": []map[string]any{
						{
							"destination_cidr": "0.0.0.0/0",
							"gateway_id":       "igw-12345678",
							"state":            "blackhole",
						},
					},
				},
			},
			want: false,
		},
		{
			name: "default route to NAT gateway",
			resource: cloud.Resource{
				Type:     "aws.ec2.route_table",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"routes": []map[string]any{
						{
							"destination_cidr": "0.0.0.0/0",
							"nat_gateway_id":   "nat-12345678",
							"state":            "active",
						},
					},
				},
			},
			want: false,
		},
		{
			name: "non-default route to internet gateway",
			resource: cloud.Resource{
				Type:     "aws.ec2.route_table",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"routes": []map[string]any{
						{
							"destination_cidr": "10.0.0.0/16",
							"gateway_id":       "igw-12345678",
							"state":            "active",
						},
					},
				},
			},
			want: false,
		},
		{
			name: "missing route data",
			resource: cloud.Resource{
				Type:       "aws.ec2.route_table",
				Provider:   cloud.ProviderAWS,
				Properties: map[string]any{},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := awsRouteTableHasActiveInternetGatewayRoute(tt.resource); got != tt.want {
				t.Errorf("awsRouteTableHasActiveInternetGatewayRoute() = %v, want %v", got, tt.want)
			}
		})
	}
}
func TestFindAWSActiveInternetGatewayRoute(t *testing.T) {
	base := cloud.Resource{
		Type:     "aws.ec2.route_table",
		Provider: cloud.ProviderAWS,
	}

	t.Run("returns exact active route evidence", func(t *testing.T) {
		route := map[string]any{
			"destination_cidr": "0.0.0.0/0",
			"gateway_id":       "igw-12345678",
			"state":            "active",
			"origin":           "CreateRoute",
		}
		resource := base
		resource.Properties = map[string]any{
			"routes": []map[string]any{route},
		}

		got, found := findAWSActiveInternetGatewayRoute(resource)
		if !found {
			t.Fatal("expected active Internet Gateway route")
		}
		for key, want := range route {
			if got[key] != want {
				t.Errorf("route evidence %q = %#v, want %#v", key, got[key], want)
			}
		}
	})

	t.Run("rejects ambiguous active default routes", func(t *testing.T) {
		resource := base
		resource.Properties = map[string]any{
			"routes": []map[string]any{
				{
					"destination_cidr": "0.0.0.0/0",
					"gateway_id":       "igw-11111111",
					"state":            "active",
				},
				{
					"destination_cidr": "0.0.0.0/0",
					"gateway_id":       "igw-22222222",
					"state":            "active",
				},
			},
		}

		if _, found := findAWSActiveInternetGatewayRoute(resource); found {
			t.Fatal("expected ambiguous route evidence to be rejected")
		}
	})

	t.Run("rejects wrong resource identity", func(t *testing.T) {
		resource := base
		resource.Type = "aws.ec2.subnet"
		resource.Properties = map[string]any{
			"routes": []map[string]any{
				{
					"destination_cidr": "0.0.0.0/0",
					"gateway_id":       "igw-12345678",
					"state":            "active",
				},
			},
		}

		if _, found := findAWSActiveInternetGatewayRoute(resource); found {
			t.Fatal("expected wrong resource type to be rejected")
		}
	})
}

func TestFindAWSUnrestrictedSSHGroups(t *testing.T) {
	tests := []struct {
		name       string
		rules      []map[string]any
		wantGroups []string
		wantKnown  bool
	}{
		{
			name: "unrestricted TCP SSH",
			rules: []map[string]any{
				{
					"protocol":    "tcp",
					"from_port":   int32(22),
					"to_port":     int32(22),
					"ipv4_ranges": []string{"0.0.0.0/0"},
				},
			},
			wantGroups: []string{"sg-123"},
			wantKnown:  true,
		},
		{
			name: "SSH restricted to private network",
			rules: []map[string]any{
				{
					"protocol":    "tcp",
					"from_port":   int32(22),
					"to_port":     int32(22),
					"ipv4_ranges": []string{"10.0.0.0/8"},
				},
			},
			wantKnown: true,
		},
		{
			name: "TCP rule does not include SSH",
			rules: []map[string]any{
				{
					"protocol":    "tcp",
					"from_port":   int32(80),
					"to_port":     int32(80),
					"ipv4_ranges": []string{"0.0.0.0/0"},
				},
			},
			wantKnown: true,
		},
		{
			name: "all protocols unrestricted",
			rules: []map[string]any{
				{
					"protocol":    "-1",
					"ipv4_ranges": []string{"0.0.0.0/0"},
				},
			},
			wantGroups: []string{"sg-123"},
			wantKnown:  true,
		},
		{
			name:      "no ingress rules",
			rules:     []map[string]any{},
			wantKnown: true,
		},
		{
			name: "missing TCP port data",
			rules: []map[string]any{
				{
					"protocol":    "tcp",
					"ipv4_ranges": []string{"0.0.0.0/0"},
				},
			},
			wantKnown: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := cloud.Inventory{
				Provider: cloud.ProviderAWS,
				Coverage: []cloud.Coverage{
					{
						Provider: cloud.ProviderAWS,
						Category: "ec2_security_groups",
						Status:   cloud.CoverageCompleted,
					},
				},
				Resources: []cloud.Resource{
					{
						ID:       "sg-123",
						Type:     "aws.ec2.security_group",
						Provider: cloud.ProviderAWS,
						Properties: map[string]any{
							"group_id":      "sg-123",
							"ingress_rules": tt.rules,
						},
					},
				},
			}

			instance := cloud.Resource{
				Properties: map[string]any{
					"security_groups": []map[string]string{
						{"id": "sg-123", "name": "web"},
					},
				},
			}

			got, known := findAWSUnrestrictedSSHGroups(inv, instance)

			if known != tt.wantKnown {
				t.Fatalf("known = %v, want %v", known, tt.wantKnown)
			}

			if !known {
				return
			}

			if len(got) != len(tt.wantGroups) {
				t.Fatalf("groups = %v, want %v", got, tt.wantGroups)
			}

			for i := range got {
				if got[i] != tt.wantGroups[i] {
					t.Errorf("groups = %v, want %v", got, tt.wantGroups)
					break
				}
			}
		})
	}
}

func TestFindAWSUnrestrictedSSHGroupsRequiresCompleteEvidence(t *testing.T) {
	instance := cloud.Resource{
		Properties: map[string]any{
			"security_groups": []map[string]string{
				{"id": "sg-123", "name": "web"},
			},
		},
	}

	tests := []struct {
		name      string
		coverage  cloud.CoverageStatus
		resources []cloud.Resource
	}{
		{
			name:     "partial coverage",
			coverage: cloud.CoveragePartial,
		},
		{
			name:     "missing attached group",
			coverage: cloud.CoverageCompleted,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := cloud.Inventory{
				Provider: cloud.ProviderAWS,
				Coverage: []cloud.Coverage{
					{
						Provider: cloud.ProviderAWS,
						Category: "ec2_security_groups",
						Status:   tt.coverage,
					},
				},
				Resources: tt.resources,
			}

			groups, known := findAWSUnrestrictedSSHGroups(inv, instance)

			if known {
				t.Fatalf("expected unknown evidence, got groups %v", groups)
			}
		})
	}
}
func TestResolveAWSNetworkACL(t *testing.T) {
	tests := []struct {
		name         string
		coverage     cloud.CoverageStatus
		associations [][]map[string]string
		wantKnown    bool
		wantID       string
	}{
		{
			name:     "unique subnet association",
			coverage: cloud.CoverageCompleted,
			associations: [][]map[string]string{
				{{"association_id": "aclassoc-123", "subnet_id": "subnet-123"}},
			},
			wantKnown: true,
			wantID:    "acl-123",
		},
		{
			name:     "no matching association",
			coverage: cloud.CoverageCompleted,
			associations: [][]map[string]string{
				{{"subnet_id": "subnet-other"}},
			},
		},
		{
			name:     "ambiguous associations",
			coverage: cloud.CoverageCompleted,
			associations: [][]map[string]string{
				{{"association_id": "aclassoc-456", "subnet_id": "subnet-123"}},
				{{"association_id": "aclassoc-789", "subnet_id": "subnet-123"}},
			},
		},
		{
			name:     "incomplete coverage",
			coverage: cloud.CoveragePartial,
			associations: [][]map[string]string{
				{{"subnet_id": "subnet-123"}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := cloud.Inventory{
				Provider: cloud.ProviderAWS,
				Coverage: []cloud.Coverage{
					{
						Provider: cloud.ProviderAWS,
						Category: "ec2_network_acls",
						Status:   tt.coverage,
					},
				},
			}

			for i, associations := range tt.associations {
				inv.Resources = append(inv.Resources, cloud.Resource{
					ID:       []string{"acl-123", "acl-456"}[i],
					Type:     "aws.ec2.network_acl",
					Provider: cloud.ProviderAWS,
					Properties: map[string]any{
						"associations": associations,
					},
				})
			}

			got, known := resolveAWSNetworkACL(inv, "subnet-123")
			if known != tt.wantKnown {
				t.Fatalf("known = %v, want %v", known, tt.wantKnown)
			}
			if known && got.ID != tt.wantID {
				t.Errorf("ACL ID = %q, want %q", got.ID, tt.wantID)
			}
		})
	}
}
func TestResolveAWSNetworkACLAssociation(t *testing.T) {
	inv := cloud.Inventory{
		Provider: cloud.ProviderAWS,
		Coverage: []cloud.Coverage{
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_network_acls",
				Status:   cloud.CoverageCompleted,
			},
		},
		Resources: []cloud.Resource{
			{
				ID:       "acl-123",
				Type:     "aws.ec2.network_acl",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"associations": []map[string]string{
						{
							"association_id": "aclassoc-other",
							"subnet_id":      "subnet-other",
						},
						{
							"association_id": "aclassoc-123",
							"subnet_id":      "subnet-123",
						},
					},
				},
			},
		},
	}

	acl, association, found :=
		resolveAWSNetworkACLAssociation(inv, "subnet-123")

	if !found {
		t.Fatal("expected NACL association evidence to resolve")
	}
	if acl.ID != "acl-123" {
		t.Errorf("ACL ID = %q, want %q", acl.ID, "acl-123")
	}
	if association["association_id"] != "aclassoc-123" {
		t.Errorf("association ID = %q, want %q",
			association["association_id"], "aclassoc-123")
	}
	if association["subnet_id"] != "subnet-123" {
		t.Errorf("association subnet ID = %q, want %q",
			association["subnet_id"], "subnet-123")
	}
}

func TestAWSNetworkACLAllowsIPv4TCPRange(t *testing.T) {
	rule := func(number int32, protocol, action, cidr string, egress bool, from, to int32) map[string]any {
		entry := map[string]any{
			"rule_number": number,
			"protocol":    protocol,
			"rule_action": action,
			"egress":      egress,
			"ipv4_cidr":   cidr,
			"ipv6_cidr":   "",
		}
		if protocol == "6" || protocol == "tcp" {
			entry["port_range"] = map[string]int32{
				"from": from,
				"to":   to,
			}
		}
		return entry
	}

	tests := []struct {
		name      string
		entries   []map[string]any
		egress    bool
		from      int32
		to        int32
		wantAllow bool
		wantKnown bool
	}{
		{
			name: "unrestricted inbound SSH allowed",
			entries: []map[string]any{
				rule(100, "6", "allow", "0.0.0.0/0", false, 22, 22),
			},
			from: 22, to: 22, wantAllow: true, wantKnown: true,
		},
		{
			name: "earlier narrow deny blocks unrestricted SSH",
			entries: []map[string]any{
				rule(90, "6", "deny", "10.0.0.0/8", false, 22, 22),
				rule(100, "6", "allow", "0.0.0.0/0", false, 22, 22),
			},
			from: 22, to: 22, wantAllow: false, wantKnown: true,
		},
		{
			name: "earlier universal deny blocks SSH",
			entries: []map[string]any{
				rule(90, "6", "deny", "0.0.0.0/0", false, 22, 22),
				rule(100, "6", "allow", "0.0.0.0/0", false, 22, 22),
			},
			from: 22, to: 22, wantAllow: false, wantKnown: true,
		},
		{
			name: "narrow allow does not prove unrestricted access",
			entries: []map[string]any{
				rule(90, "6", "allow", "10.0.0.0/8", false, 22, 22),
			},
			from: 22, to: 22, wantAllow: false, wantKnown: true,
		},
		{
			name: "earlier unrelated port deny does not block SSH",
			entries: []map[string]any{
				rule(90, "6", "deny", "0.0.0.0/0", false, 80, 80),
				rule(100, "6", "allow", "0.0.0.0/0", false, 22, 22),
			},
			from: 22, to: 22, wantAllow: true, wantKnown: true,
		},
		{
			name: "all protocols allow requested range",
			entries: []map[string]any{
				rule(100, "-1", "allow", "0.0.0.0/0", false, 0, 0),
			},
			from: 1024, to: 65535, wantAllow: true, wantKnown: true,
		},
		{
			name: "outbound direction evaluated independently",
			entries: []map[string]any{
				rule(100, "6", "allow", "0.0.0.0/0", true, 1024, 65535),
			},
			egress: true, from: 1024, to: 65535,
			wantAllow: true, wantKnown: true,
		},
		{
			name:    "missing entries is unknown",
			entries: nil,
			from:    22, to: 22, wantAllow: false, wantKnown: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			properties := map[string]any{}
			if tt.entries != nil {
				properties["entries"] = tt.entries
			}

			resource := cloud.Resource{
				ID:         "acl-test",
				Type:       "aws.ec2.network_acl",
				Provider:   cloud.ProviderAWS,
				Properties: properties,
			}

			gotAllow, gotKnown := awsNetworkACLAllowsIPv4TCPRange(
				resource, tt.egress, tt.from, tt.to,
			)

			if gotAllow != tt.wantAllow || gotKnown != tt.wantKnown {
				t.Fatalf(
					"got (allowed=%v, known=%v), want (allowed=%v, known=%v)",
					gotAllow, gotKnown, tt.wantAllow, tt.wantKnown,
				)
			}
		})
	}
}
func TestSubtractAWSIPv4Prefix(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		cut        string
		wantCount  int
		wantRemain []string
	}{
		{
			name:       "subtract one quarter",
			source:     "10.0.0.0/24",
			cut:        "10.0.0.0/26",
			wantCount:  2,
			wantRemain: []string{"10.0.0.64/26", "10.0.0.128/25"},
		},
		{
			name:       "subtract middle quarter",
			source:     "10.0.0.0/24",
			cut:        "10.0.0.64/26",
			wantCount:  2,
			wantRemain: []string{"10.0.0.0/26", "10.0.0.128/25"},
		},
		{
			name:      "subtract entire range",
			source:    "10.0.0.0/24",
			cut:       "10.0.0.0/24",
			wantCount: 0,
		},
		{
			name:       "non overlapping prefixes",
			source:     "10.0.0.0/24",
			cut:        "10.0.1.0/24",
			wantCount:  1,
			wantRemain: []string{"10.0.0.0/24"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := netip.MustParsePrefix(tt.source)
			cut := netip.MustParsePrefix(tt.cut)

			got := subtractAWSIPv4Prefix(source, cut)
			if len(got) != tt.wantCount {
				t.Fatalf("got %d prefixes, want %d: %v",
					len(got), tt.wantCount, got)
			}

			var gotStrings []string
			if len(got) > 0 {
				gotStrings = make([]string, len(got))
			}
			for i, prefix := range got {
				gotStrings[i] = prefix.String()
			}
			sort.Strings(gotStrings)
			sort.Strings(tt.wantRemain)

			if !reflect.DeepEqual(gotStrings, tt.wantRemain) {
				t.Fatalf("got %v, want %v", gotStrings, tt.wantRemain)
			}
		})
	}
}
func TestAWSNetworkACLDefaultDenyRule(t *testing.T) {
	resource := cloud.Resource{
		Provider: cloud.ProviderAWS,
		Type:     "aws.ec2.network_acl",
		Properties: map[string]any{
			"entries": []map[string]any{
				{
					"rule_number": int32(100),
					"protocol":    "6",
					"rule_action": "allow",
					"egress":      false,
					"ipv4_cidr":   "10.0.0.0/8",
					"port_range": map[string]int32{
						"from": 22,
						"to":   22,
					},
				},
				{
					"rule_number": int32(32767),
					"protocol":    "-1",
					"rule_action": "deny",
					"egress":      false,
					"ipv4_cidr":   "0.0.0.0/0",
				},
			},
		},
	}

	allowed, known := awsNetworkACLAllowsIPv4TCPRange(
		resource, false, 22, 22,
	)

	if !known {
		t.Fatal("expected NACL evaluation to be known")
	}
	if allowed {
		t.Fatal("expected default deny to block sources outside the earlier allow rule")
	}
}
func TestResolveAWSInstanceSubnet(t *testing.T) {
	tests := []struct {
		name      string
		coverage  cloud.CoverageStatus
		resources []cloud.Resource
		wantKnown bool
	}{
		{
			name:     "available subnet in matching VPC",
			coverage: cloud.CoverageCompleted,
			resources: []cloud.Resource{{
				ID:       "subnet-123",
				Type:     "aws.ec2.subnet",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"subnet_id": "subnet-123",
					"vpc_id":    "vpc-123",
					"state":     "available",
				},
			}},
			wantKnown: true,
		},
		{
			name:     "subnet belongs to another VPC",
			coverage: cloud.CoverageCompleted,
			resources: []cloud.Resource{{
				ID:       "subnet-123",
				Type:     "aws.ec2.subnet",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"subnet_id": "subnet-123",
					"vpc_id":    "vpc-other",
					"state":     "available",
				},
			}},
		},
		{
			name:     "subnet not available",
			coverage: cloud.CoverageCompleted,
			resources: []cloud.Resource{{
				ID:       "subnet-123",
				Type:     "aws.ec2.subnet",
				Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"subnet_id": "subnet-123",
					"vpc_id":    "vpc-123",
					"state":     "pending",
				},
			}},
		},
		{
			name:     "duplicate subnet identity",
			coverage: cloud.CoverageCompleted,
			resources: []cloud.Resource{
				{
					ID:       "subnet-123",
					Type:     "aws.ec2.subnet",
					Provider: cloud.ProviderAWS,
					Properties: map[string]any{
						"subnet_id": "subnet-123",
						"vpc_id":    "vpc-123",
						"state":     "available",
					},
				},
				{
					ID:       "subnet-123",
					Type:     "aws.ec2.subnet",
					Provider: cloud.ProviderAWS,
					Properties: map[string]any{
						"subnet_id": "subnet-123",
						"vpc_id":    "vpc-123",
						"state":     "available",
					},
				},
			},
		},
		{
			name:     "incomplete subnet coverage",
			coverage: cloud.CoveragePartial,
		},
		{
			name:     "missing subnet",
			coverage: cloud.CoverageCompleted,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := cloud.Inventory{
				Provider: cloud.ProviderAWS,
				Coverage: []cloud.Coverage{{
					Provider: cloud.ProviderAWS,
					Category: "ec2_subnets",
					Status:   tt.coverage,
				}},
				Resources: tt.resources,
			}

			_, known := resolveAWSInstanceSubnet(
				inv, "vpc-123", "subnet-123",
			)
			if known != tt.wantKnown {
				t.Fatalf("known = %v, want %v", known, tt.wantKnown)
			}
		})
	}
}

func awsPublicSSHTestInventory() cloud.Inventory {
	inv := cloud.Inventory{
		Provider:  cloud.ProviderAWS,
		AccountID: "123456789012",
		Coverage: []cloud.Coverage{
			{Provider: cloud.ProviderAWS, Category: "ec2_instances", Status: cloud.CoverageCompleted},
			{Provider: cloud.ProviderAWS, Category: "ec2_subnets", Status: cloud.CoverageCompleted},
			{Provider: cloud.ProviderAWS, Category: "ec2_route_tables", Status: cloud.CoverageCompleted},
			{Provider: cloud.ProviderAWS, Category: "ec2_security_groups", Status: cloud.CoverageCompleted},
			{Provider: cloud.ProviderAWS, Category: "ec2_network_acls", Status: cloud.CoverageCompleted},
		},
		Resources: []cloud.Resource{
			{
				ID: "i-0123456789abcdef0", Name: "ssh-test", Type: "aws.ec2.instance",
				Provider: cloud.ProviderAWS, Region: "ap-southeast-2",
				Properties: map[string]any{
					"instance_id": "i-0123456789abcdef0",
					"state":       "running",
					"public_ip":   "203.0.113.10",
					"vpc_id":      "vpc-123",
					"subnet_id":   "subnet-123",
					"security_groups": []map[string]string{
						{"id": "sg-123", "name": "ssh-open"},
					},
				},
			},
			{
				ID: "subnet-123", Type: "aws.ec2.subnet", Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"subnet_id": "subnet-123",
					"vpc_id":    "vpc-123",
					"state":     "available",
				},
			},
			{
				ID: "rtb-123", Type: "aws.ec2.route_table", Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"vpc_id": "vpc-123",
					"associations": []map[string]any{
						{"association_id": "rtbassoc-main", "subnet_id": "", "main": true, "state": "associated"},
					},
					"routes": []map[string]any{
						{"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-123", "state": "active"},
					},
				},
			},
			{
				ID: "sg-123", Type: "aws.ec2.security_group", Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"group_id": "sg-123",
					"ingress_rules": []map[string]any{
						{
							"protocol":    "tcp",
							"from_port":   int32(22),
							"to_port":     int32(22),
							"ipv4_ranges": []string{"0.0.0.0/0"},
						},
					},
				},
			},
			{
				ID: "acl-123", Type: "aws.ec2.network_acl", Provider: cloud.ProviderAWS,
				Properties: map[string]any{
					"associations": []map[string]string{
						{"association_id": "aclassoc-123", "subnet_id": "subnet-123"},
					},
					"entries": []map[string]any{
						{
							"rule_number": int32(100),
							"protocol":    "6",
							"rule_action": "allow",
							"egress":      false,
							"ipv4_cidr":   "0.0.0.0/0",
							"port_range":  map[string]int32{"from": 22, "to": 22},
						},
						{
							"rule_number": int32(100),
							"protocol":    "6",
							"rule_action": "allow",
							"egress":      true,
							"ipv4_cidr":   "0.0.0.0/0",
							"port_range":  map[string]int32{"from": 1024, "to": 65535},
						},
					},
				},
			},
		},
	}
	return inv
}

func countAWSFinding(report Report, id string) int {
	count := 0
	for _, finding := range report.Findings {
		if finding.ID == id {
			count++
		}
	}
	return count
}

func TestRunAWSPublicSSHPath(t *testing.T) {
	inv := awsPublicSSHTestInventory()
	report := NewReport()

	RunAWSChecks(&report, inv)

	if got := countAWSFinding(report, "AWS002"); got != 1 {
		t.Fatalf("expected one AWS002 finding, got %d; findings: %+v", got, report.Findings)
	}

	var finding *Finding
	for i := range report.Findings {
		if report.Findings[i].ID == "AWS002" {
			finding = &report.Findings[i]
			break
		}
	}

	if finding == nil {
		t.Fatal("AWS002 finding not found")
	}
	if finding.Status != StatusWarning {
		t.Errorf("expected warning status, got %q", finding.Status)
	}
	if finding.Severity != "high" {
		t.Errorf("expected high severity, got %q", finding.Severity)
	}
	if finding.Evidence["host_firewall_assessed"] != false {
		t.Errorf("expected host firewall to be explicitly unassessed, got %v", finding.Evidence["host_firewall_assessed"])
	}
	if finding.Evidence["ssh_service_assessed"] != false {
		t.Errorf("expected SSH service to be explicitly unassessed, got %v", finding.Evidence["ssh_service_assessed"])
	}
	if finding.Evidence["network_acl_id"] != "acl-123" {
		t.Errorf("unexpected NACL evidence: %v", finding.Evidence["network_acl_id"])
	}

	provenance := map[string]any{
		"route_table_association_id":        "rtbassoc-main",
		"route_table_association_subnet_id": "",
		"route_table_association_main":      true,
		"route_table_association_state":     "associated",
		"route_table_association_selection": "vpc_main",
		"internet_gateway_id":               "igw-123",
		"internet_gateway_route_state":      "active",
		"network_acl_association_id":        "aclassoc-123",
		"network_acl_association_subnet_id": "subnet-123",
	}

	for key, want := range provenance {
		if got := finding.Evidence[key]; got != want {
			t.Errorf("evidence[%q] = %#v, want %#v", key, got, want)
		}
	}

	securityGroups, ok := finding.Evidence["security_groups_allowing_ssh"].([]string)
	if !ok || len(securityGroups) != 1 || securityGroups[0] != "sg-123" {
		t.Errorf("unexpected security groups allowing SSH: %#v", finding.Evidence["security_groups_allowing_ssh"])
	}

	sgRules, ok := finding.Evidence["security_group_rules"].([]map[string]any)
	if !ok || len(sgRules) == 0 {
		t.Fatalf("expected security-group rule evidence, got %#v", finding.Evidence["security_group_rules"])
	}
	if sgRules[0]["security_group_id"] != "sg-123" ||
		sgRules[0]["source_ipv4_cidr"] != "0.0.0.0/0" {
		t.Errorf("unexpected security-group rule proof: %#v", sgRules[0])
	}

	ingressRules, ok := finding.Evidence["network_acl_ingress_rules"].([]map[string]any)
	if !ok || len(ingressRules) == 0 {
		t.Fatalf("expected NACL ingress rule evidence, got %#v", finding.Evidence["network_acl_ingress_rules"])
	}
	if ingressRules[0]["action"] != "allow" ||
		ingressRules[0]["egress"] != false ||
		ingressRules[0]["ipv4_cidr"] != "0.0.0.0/0" ||
		ingressRules[0]["matched_port_from"] != int32(22) ||
		ingressRules[0]["matched_port_to"] != int32(22) {
		t.Errorf("unexpected NACL ingress proof: %#v", ingressRules[0])
	}

	egressRules, ok := finding.Evidence["network_acl_egress_rules"].([]map[string]any)
	if !ok || len(egressRules) == 0 {
		t.Fatalf("expected NACL egress rule evidence, got %#v", finding.Evidence["network_acl_egress_rules"])
	}
	if egressRules[0]["action"] != "allow" ||
		egressRules[0]["egress"] != true ||
		egressRules[0]["ipv4_cidr"] != "0.0.0.0/0" ||
		egressRules[0]["matched_port_from"] != int32(1024) ||
		egressRules[0]["matched_port_to"] != int32(65535) {
		t.Errorf("unexpected NACL egress proof: %#v", egressRules[0])
	}
}

func TestRunAWSPublicSSHPathRejectsInsufficientEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*cloud.Inventory)
	}{
		{
			name: "no active internet gateway route",
			mutate: func(inv *cloud.Inventory) {
				for i := range inv.Resources {
					if inv.Resources[i].Type == "aws.ec2.route_table" {
						inv.Resources[i].Properties["routes"] = []map[string]any{
							{"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-123", "state": "blackhole"},
						}
					}
				}
			},
		},
		{
			name: "NACL blocks inbound SSH",
			mutate: func(inv *cloud.Inventory) {
				for i := range inv.Resources {
					if inv.Resources[i].Type == "aws.ec2.network_acl" {
						inv.Resources[i].Properties["entries"] = []map[string]any{
							{
								"rule_number": int32(100), "protocol": "6",
								"rule_action": "deny", "egress": false,
								"ipv4_cidr":  "0.0.0.0/0",
								"port_range": map[string]int32{"from": 22, "to": 22},
							},
						}
					}
				}
			},
		},
		{
			name: "NACL blocks outbound ephemeral return traffic",
			mutate: func(inv *cloud.Inventory) {
				for i := range inv.Resources {
					if inv.Resources[i].Type == "aws.ec2.network_acl" {
						inv.Resources[i].Properties["entries"] = []map[string]any{
							{
								"rule_number": int32(100), "protocol": "6",
								"rule_action": "allow", "egress": false,
								"ipv4_cidr":  "0.0.0.0/0",
								"port_range": map[string]int32{"from": 22, "to": 22},
							},
							{
								"rule_number": int32(100), "protocol": "6",
								"rule_action": "deny", "egress": true,
								"ipv4_cidr":  "0.0.0.0/0",
								"port_range": map[string]int32{"from": 1024, "to": 65535},
							},
						}
					}
				}
			},
		},
		{
			name: "incomplete NACL coverage",
			mutate: func(inv *cloud.Inventory) {
				for i := range inv.Coverage {
					if inv.Coverage[i].Category == "ec2_network_acls" {
						inv.Coverage[i].Status = cloud.CoveragePartial
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsPublicSSHTestInventory()
			tt.mutate(&inv)

			report := NewReport()
			RunAWSChecks(&report, inv)

			if got := countAWSFinding(report, "AWS002"); got != 0 {
				t.Errorf("expected no AWS002 finding with insufficient exposure evidence, got %d", got)
			}
		})
	}
}

func TestAWSNetworkACLRuleNumbersAreUniquePerDirection(t *testing.T) {
	acl := cloud.Resource{
		ID:       "acl-direction-test",
		Type:     "aws.ec2.network_acl",
		Provider: cloud.ProviderAWS,
		Properties: map[string]any{
			"entries": []map[string]any{
				{
					"rule_number": int32(100),
					"protocol":    "6",
					"rule_action": "allow",
					"egress":      false,
					"ipv4_cidr":   "0.0.0.0/0",
					"port_range":  map[string]int32{"from": 22, "to": 22},
				},
				{
					"rule_number": int32(100),
					"protocol":    "6",
					"rule_action": "allow",
					"egress":      true,
					"ipv4_cidr":   "0.0.0.0/0",
					"port_range":  map[string]int32{"from": 1024, "to": 65535},
				},
			},
		},
	}

	allowed, known := awsNetworkACLAllowsIPv4TCPRange(acl, false, 22, 22)
	if !known || !allowed {
		t.Errorf("same rule number in opposite directions should be valid for inbound; allowed=%v known=%v", allowed, known)
	}

	allowed, known = awsNetworkACLAllowsIPv4TCPRange(acl, true, 1024, 65535)
	if !known || !allowed {
		t.Errorf("same rule number in opposite directions should be valid for outbound; allowed=%v known=%v", allowed, known)
	}

	entries := acl.Properties["entries"].([]map[string]any)
	duplicate := make(map[string]any)
	for key, value := range entries[0] {
		duplicate[key] = value
	}
	duplicate["rule_action"] = "deny"
	entries = append(entries, duplicate)
	acl.Properties["entries"] = entries

	allowed, known = awsNetworkACLAllowsIPv4TCPRange(acl, false, 22, 22)
	if known || allowed {
		t.Errorf("duplicate rule numbers in the same direction should be unknown; allowed=%v known=%v", allowed, known)
	}
}

func TestResolveAWSEffectiveRouteTableEvidenceAssociationID(t *testing.T) {
	tests := []struct {
		name        string
		association map[string]any
		subnetID    string
		wantFound   bool
		wantID      string
		wantSource  string
	}{
		{
			name: "valid main table fallback",
			association: map[string]any{
				"association_id": "rtbassoc-main",
				"subnet_id":      "",
				"main":           true,
				"state":          "associated",
			},
			subnetID:   "subnet-1",
			wantFound:  true,
			wantID:     "rtbassoc-main",
			wantSource: "vpc_main",
		},
		{
			name: "explicit association missing ID",
			association: map[string]any{
				"subnet_id": "subnet-1",
				"main":      false,
				"state":     "associated",
			},
			subnetID: "subnet-1",
		},
		{
			name: "main association missing ID",
			association: map[string]any{
				"subnet_id": "",
				"main":      true,
				"state":     "associated",
			},
			subnetID: "subnet-1",
		},
		{
			name: "explicit association blank ID",
			association: map[string]any{
				"association_id": "  ",
				"subnet_id":      "subnet-1",
				"main":           false,
				"state":          "associated",
			},
			subnetID: "subnet-1",
		},
		{
			name: "main association blank ID",
			association: map[string]any{
				"association_id": "",
				"subnet_id":      "",
				"main":           true,
				"state":          "associated",
			},
			subnetID: "subnet-1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := awsRouteTableCoverageInventory()
			inv.Coverage[0].Status = cloud.CoverageCompleted
			inv.Resources = []cloud.Resource{
				awsRouteTableResourceForTest(
					"rtb-test",
					"vpc-1",
					[]map[string]any{tt.association},
				),
			}

			_, association, selection, found :=
				resolveAWSEffectiveRouteTableEvidence(inv, "vpc-1", tt.subnetID)

			if found != tt.wantFound {
				t.Fatalf("found = %v, want %v", found, tt.wantFound)
			}

			if !tt.wantFound {
				return
			}

			if got := association["association_id"]; got != tt.wantID {
				t.Errorf("association ID = %#v, want %q", got, tt.wantID)
			}

			if selection != tt.wantSource {
				t.Errorf("selection = %q, want %q", selection, tt.wantSource)
			}
		})
	}
}
