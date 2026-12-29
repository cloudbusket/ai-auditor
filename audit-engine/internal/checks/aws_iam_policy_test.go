package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func awsIAMPolicyDocument(document string) cloud.AWSIAMPolicyDocument {
	return cloud.AWSIAMPolicyDocument{Document: document}
}

func awsIAMPolicyCoverageComplete() cloud.Coverage {
	return cloud.Coverage{
		Provider: cloud.ProviderAWS,
		Category: "iam_authorization_details",
		Status:   cloud.CoverageCompleted,
	}
}

func TestAWSIAMFindUnrestrictedGrant(t *testing.T) {
	tests := []struct {
		name       string
		document   cloud.AWSIAMPolicyDocument
		wantMatch  bool
		wantNumber []int
	}{
		{
			name:       "single statement object",
			document:   awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`),
			wantMatch:  true,
			wantNumber: []int{1},
		},
		{
			name: "statement array with wildcard values",
			document: awsIAMPolicyDocument(`{
				"Statement":[
					{"Effect":"Deny","Action":"*","Resource":"*"},
					{"Effect":"Allow","Action":["s3:GetObject","*"],"Resource":["arn:aws:s3:::example/*","*"]}
				]
			}`),
			wantMatch:  true,
			wantNumber: []int{2},
		},
		{
			name: "multiple matching statements",
			document: awsIAMPolicyDocument(`{
				"Statement":[
					{"Effect":"Allow","Action":"*","Resource":"*"},
					{"Effect":"Allow","Action":"*","Resource":"*"}
				]
			}`),
			wantMatch:  true,
			wantNumber: []int{1, 2},
		},
		{
			name:      "condition is conservatively excluded",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{}}}`),
			wantMatch: false,
		},
		{
			name:      "NotAction is excluded",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","NotAction":"iam:DeleteUser","Resource":"*"}}`),
			wantMatch: false,
		},
		{
			name:      "NotResource is excluded",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","NotResource":"arn:aws:s3:::protected"}}`),
			wantMatch: false,
		},
		{
			name:      "explicit deny",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}`),
			wantMatch: false,
		},
		{
			name:      "service wildcard is not global wildcard",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"ec2:*","Resource":"*"}}`),
			wantMatch: false,
		},
		{
			name:      "resource wildcard required",
			document:  awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::example/*"}}`),
			wantMatch: false,
		},
		{
			name:      "missing statement",
			document:  awsIAMPolicyDocument(`{"Version":"2012-10-17"}`),
			wantMatch: false,
		},
		{
			name:      "malformed JSON",
			document:  awsIAMPolicyDocument(`{"Statement":`),
			wantMatch: false,
		},
		{
			name: "decode error",
			document: cloud.AWSIAMPolicyDocument{
				Document:    `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
				DecodeError: "URL decoding failed",
			},
			wantMatch: false,
		},
		{
			name:      "empty document",
			document:  cloud.AWSIAMPolicyDocument{},
			wantMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matched := awsIAMFindUnrestrictedGrant(tt.document, "v1")

			if matched != tt.wantMatch {
				t.Fatalf("expected matched=%v, got %v", tt.wantMatch, matched)
			}
			if !matched {
				return
			}
			if got.VersionID != "v1" {
				t.Errorf("expected version v1, got %q", got.VersionID)
			}
			if len(got.StatementNumbers) != len(tt.wantNumber) {
				t.Fatalf("expected statement numbers %v, got %v", tt.wantNumber, got.StatementNumbers)
			}
			for i := range tt.wantNumber {
				if got.StatementNumbers[i] != tt.wantNumber[i] {
					t.Errorf("expected statement numbers %v, got %v", tt.wantNumber, got.StatementNumbers)
					break
				}
			}
		})
	}
}

func TestAWSIAMPolicyStatementStructuralValidation(t *testing.T) {
	tests := []struct {
		name      string
		statement string
		wantValid bool
		wantMatch bool
	}{
		{"missing effect", `{"Action":"*","Resource":"*"}`, false, false},
		{"invalid effect", `{"Effect":"allow","Action":"*","Resource":"*"}`, false, false},
		{"non-string effect", `{"Effect":true,"Action":"*","Resource":"*"}`, false, false},
		{"missing action", `{"Effect":"Allow","Resource":"*"}`, false, false},
		{"missing resource", `{"Effect":"Allow","Action":"*"}`, false, false},
		{"both action fields", `{"Effect":"Allow","Action":"*","NotAction":"iam:*","Resource":"*"}`, false, false},
		{"null action with NotAction", `{"Effect":"Allow","Action":null,"NotAction":"iam:*","Resource":"*"}`, false, false},
		{"both resource fields", `{"Effect":"Allow","Action":"*","Resource":"*","NotResource":"arn:aws:s3:::x"}`, false, false},
		{"null resource with NotResource", `{"Effect":"Allow","Action":"*","Resource":null,"NotResource":"arn:aws:s3:::x"}`, false, false},
		{"action wrong type", `{"Effect":"Allow","Action":true,"Resource":"*"}`, false, false},
		{"empty action array", `{"Effect":"Allow","Action":[],"Resource":"*"}`, false, false},
		{"blank action", `{"Effect":"Allow","Action":" ","Resource":"*"}`, false, false},
		{"resource wrong type", `{"Effect":"Allow","Action":"*","Resource":7}`, false, false},
		{"empty resource array", `{"Effect":"Allow","Action":"*","Resource":[]}`, false, false},
		{"blank resource", `{"Effect":"Allow","Action":"*","Resource":" "}`, false, false},
		{"condition wrong type", `{"Effect":"Allow","Action":"*","Resource":"*","Condition":[]}`, false, false},
		{"valid NotAction", `{"Effect":"Allow","NotAction":"iam:DeleteUser","Resource":"*"}`, true, false},
		{"valid NotResource", `{"Effect":"Allow","Action":"*","NotResource":"arn:aws:s3:::protected"}`, true, false},
		{"valid conditional wildcard", `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{}}`, true, false},
		{"valid unrestricted allow", `{"Effect":"Allow","Action":"*","Resource":"*"}`, true, true},
		{"valid explicit deny", `{"Effect":"Deny","Action":"*","Resource":"*"}`, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			document := awsIAMPolicyDocument(`{"Statement":` + tt.statement + `}`)
			_, matched, valid := awsIAMInspectPolicyDocument(document, "v1")
			if valid != tt.wantValid {
				t.Errorf("expected valid=%v, got %v", tt.wantValid, valid)
			}
			if matched != tt.wantMatch {
				t.Errorf("expected matched=%v, got %v", tt.wantMatch, matched)
			}
		})
	}
}

func TestAWSIAMFindManagedPolicyRequiresUniqueARN(t *testing.T) {
	policy := cloud.AWSIAMManagedPolicy{
		ARN:        "arn:aws:iam::123456789012:policy/admin",
		PolicyName: "admin",
	}

	tests := []struct {
		name      string
		policies  []cloud.AWSIAMManagedPolicy
		arn       string
		wantFound bool
	}{
		{"unique exact ARN", []cloud.AWSIAMManagedPolicy{policy}, policy.ARN, true},
		{"missing ARN", nil, policy.ARN, false},
		{"different ARN", []cloud.AWSIAMManagedPolicy{policy}, "arn:aws:iam::123456789012:policy/other", false},
		{"ambiguous duplicate ARN", []cloud.AWSIAMManagedPolicy{policy, policy}, policy.ARN, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, found := awsIAMFindManagedPolicy(tt.policies, tt.arn)
			if found != tt.wantFound {
				t.Fatalf("expected found=%v, got %v", tt.wantFound, found)
			}
		})
	}
}

func TestAWSIAMDefaultPolicyVersionRequiresExactDefault(t *testing.T) {
	defaultDocument := awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`)
	oldDocument := awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`)

	tests := []struct {
		name      string
		policy    cloud.AWSIAMManagedPolicy
		wantFound bool
		wantID    string
	}{
		{
			name: "selects declared default version",
			policy: cloud.AWSIAMManagedPolicy{
				DefaultVersionID: "v2",
				Versions: []cloud.AWSIAMPolicyVersion{
					{VersionID: "v1", IsDefaultVersion: false, Document: oldDocument},
					{VersionID: "v2", IsDefaultVersion: true, Document: defaultDocument},
				},
			},
			wantFound: true,
			wantID:    "v2",
		},
		{
			name: "missing default version ID",
			policy: cloud.AWSIAMManagedPolicy{
				Versions: []cloud.AWSIAMPolicyVersion{
					{VersionID: "v1", IsDefaultVersion: true, Document: defaultDocument},
				},
			},
		},
		{
			name: "default ID does not match default flag",
			policy: cloud.AWSIAMManagedPolicy{
				DefaultVersionID: "v2",
				Versions: []cloud.AWSIAMPolicyVersion{
					{VersionID: "v2", IsDefaultVersion: false, Document: defaultDocument},
				},
			},
		},
		{
			name: "ambiguous default versions",
			policy: cloud.AWSIAMManagedPolicy{
				DefaultVersionID: "v2",
				Versions: []cloud.AWSIAMPolicyVersion{
					{VersionID: "v2", IsDefaultVersion: true, Document: defaultDocument},
					{VersionID: "v2", IsDefaultVersion: true, Document: oldDocument},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			version, found := awsIAMDefaultPolicyVersion(tt.policy)
			if found != tt.wantFound {
				t.Fatalf("expected found=%v, got %v", tt.wantFound, found)
			}
			if found && version.VersionID != tt.wantID {
				t.Errorf("expected version %q, got %q", tt.wantID, version.VersionID)
			}
		})
	}
}

func TestRunAWSIAMChecksUnrestrictedPolicyGrants(t *testing.T) {
	const wildcardPolicy = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`

	managedARN := "arn:aws:iam::123456789012:policy/managed-admin"

	assessment := &cloud.AWSIAMAssessment{
		Provider:              cloud.ProviderAWS,
		AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
		Users: []cloud.AWSIAMUser{
			{
				UserName: "alice",
				ARN:      "arn:aws:iam::123456789012:user/alice",
				Groups:   []string{"operators", "developers"},
				InlinePolicies: []cloud.AWSIAMInlinePolicy{
					{Name: "inline-admin", Document: awsIAMPolicyDocument(wildcardPolicy)},
				},
			},
		},
		Groups: []cloud.AWSIAMGroup{
			{
				GroupName: "operators",
				ARN:       "arn:aws:iam::123456789012:group/operators",
				AttachedPolicies: []cloud.AWSIAMAttachedPolicy{
					{ARN: managedARN, Name: "managed-admin"},
				},
			},
		},
		Roles: []cloud.AWSIAMRole{
			{
				RoleName: "deployment",
				ARN:      "arn:aws:iam::123456789012:role/deployment",
				InlinePolicies: []cloud.AWSIAMInlinePolicy{
					{Name: "role-admin", Document: awsIAMPolicyDocument(wildcardPolicy)},
				},
			},
		},
		ManagedPolicies: []cloud.AWSIAMManagedPolicy{
			{
				PolicyName:       "managed-admin",
				ARN:              managedARN,
				DefaultVersionID: "v3",
				Versions: []cloud.AWSIAMPolicyVersion{
					{
						VersionID:        "v2",
						IsDefaultVersion: false,
						Document:         awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`),
					},
					{
						VersionID:        "v3",
						IsDefaultVersion: true,
						Document:         awsIAMPolicyDocument(wildcardPolicy),
					},
				},
			},
		},
	}

	report := NewReport()
	RunAWSIAMChecks(&report, assessment)

	if len(report.Findings) != 3 {
		t.Fatalf("expected three policy findings, got %d: %+v", len(report.Findings), report.Findings)
	}

	wantPrincipals := map[string]bool{
		"arn:aws:iam::123456789012:user/alice":      false,
		"arn:aws:iam::123456789012:group/operators": false,
		"arn:aws:iam::123456789012:role/deployment": false,
	}

	for _, finding := range report.Findings {
		if finding.ID != "AWS-IAM004" {
			t.Errorf("unexpected finding ID %q", finding.ID)
			continue
		}
		if _, ok := wantPrincipals[finding.Asset]; !ok {
			t.Errorf("unexpected finding asset %q", finding.Asset)
		} else {
			wantPrincipals[finding.Asset] = true
		}
		if finding.Status != StatusWarning || finding.Severity != "high" {
			t.Errorf("unexpected risk classification: %+v", finding)
		}
		if finding.Evidence["unrestricted_grant"] != true {
			t.Errorf("missing unrestricted grant evidence: %+v", finding.Evidence)
		}

		wantSource := map[string]string{
			"arn:aws:iam::123456789012:user/alice":      "principal_inline_policy",
			"arn:aws:iam::123456789012:group/operators": "direct_managed_policy_attachment",
			"arn:aws:iam::123456789012:role/deployment": "principal_inline_policy",
		}[finding.Asset]
		if got, ok := finding.Evidence["attachment_source"].(string); !ok || got != wantSource {
			t.Errorf("unexpected attachment provenance for %s: got %v, want %q",
				finding.Asset, finding.Evidence["attachment_source"], wantSource)
		}

		if finding.Asset == "arn:aws:iam::123456789012:user/alice" {
			groups, ok := finding.Evidence["principal_groups"].([]string)
			if !ok || len(groups) != 2 || groups[0] != "operators" || groups[1] != "developers" {
				t.Errorf("user group-membership provenance missing or incorrect: %#v",
					finding.Evidence["principal_groups"])
			}
		} else if _, exists := finding.Evidence["principal_groups"]; exists {
			t.Errorf("non-user finding should not contain user group memberships: %+v", finding.Evidence)
		}
		if finding.Asset == "arn:aws:iam::123456789012:group/operators" &&
			finding.Evidence["policy_version_id"] != "v3" {
			t.Errorf("managed policy finding should identify default version v3: %+v", finding.Evidence)
		}
		if finding.Explanation == nil || finding.Explanation.ImpactConfidence != "potential" {
			t.Errorf("expected potential-impact explanation: %+v", finding.Explanation)
		}
	}

	for principal, found := range wantPrincipals {
		if !found {
			t.Errorf("missing finding for principal %s", principal)
		}
	}
}

func TestRunAWSIAMChecksKeepsAuthorizationAndCredentialGatesIndependent(t *testing.T) {
	const wildcardPolicy = `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`

	root := cloud.AWSIAMCredentialIdentity{
		UserName:  "<root_account>",
		ARN:       "arn:aws:iam::123456789012:root",
		MFAActive: "false",
	}

	t.Run("incomplete authorization does not suppress fresh credential checks", func(t *testing.T) {
		assessment := awsIAMTestAssessment(root)
		assessment.AuthorizationCoverage.Status = cloud.CoveragePartial
		assessment.AuthorizationCoverage.Message = "Authorization pagination was interrupted."
		assessment.Users = []cloud.AWSIAMUser{
			{
				UserName: "alice",
				ARN:      "arn:aws:iam::123456789012:user/alice",
				InlinePolicies: []cloud.AWSIAMInlinePolicy{
					{Name: "admin", Document: awsIAMPolicyDocument(wildcardPolicy)},
				},
			},
		}

		report := NewReport()
		RunAWSIAMChecks(&report, assessment)

		found := map[string]bool{}
		for _, finding := range report.Findings {
			found[finding.ID] = true
		}
		if len(report.Findings) != 2 || !found["AWS-IAM001"] || !found["AWS-IAM004"] {
			t.Fatalf("expected root MFA and collected policy findings despite partial inventory, got %+v", report.Findings)
		}

		coverage, ok := findAWSIAMPolicyAnalysisCoverage(report)
		if !ok || coverage.Status != CoverageStatus(cloud.CoveragePartial) {
			t.Fatalf("expected policy-analysis coverage to remain partial, got %+v", coverage)
		}
		if !strings.Contains(coverage.Message, "Authorization pagination was interrupted") {
			t.Errorf("expected original inventory gap in coverage message, got %q", coverage.Message)
		}
	})

	t.Run("stale credential report does not suppress complete authorization checks", func(t *testing.T) {
		assessment := awsIAMTestAssessment()
		assessment.CredentialReport.Freshness.Status = cloud.AWSIAMEvidenceFreshnessStale
		assessment.AuthorizationCoverage = awsIAMPolicyCoverageComplete()
		assessment.Users = []cloud.AWSIAMUser{
			{
				UserName: "alice",
				ARN:      "arn:aws:iam::123456789012:user/alice",
				InlinePolicies: []cloud.AWSIAMInlinePolicy{
					{Name: "admin", Document: awsIAMPolicyDocument(wildcardPolicy)},
				},
			},
		}

		report := NewReport()
		RunAWSIAMChecks(&report, assessment)

		if len(report.Findings) != 1 || report.Findings[0].ID != "AWS-IAM004" {
			t.Fatalf("expected only the independently supported policy finding, got %+v", report.Findings)
		}
	})
}

func TestAWSIAM004FingerprintSeparatesPoliciesAndDeduplicates(t *testing.T) {
	base := Finding{
		ID:       "AWS-IAM004",
		Source:   "aws",
		Category: "identity_security",
		Asset:    "arn:aws:iam::123456789012:user/alice",
		Evidence: map[string]any{
			"policy_type": "managed",
			"policy_name": "admin",
			"policy_arn":  "arn:aws:iam::123456789012:policy/admin",
		},
	}

	samePolicy := base
	differentPolicy := base
	differentPolicy.Evidence = map[string]any{
		"policy_type": "managed",
		"policy_name": "admin",
		"policy_arn":  "arn:aws:iam::123456789012:policy/other-admin",
	}

	if stableFingerprint(base) != stableFingerprint(samePolicy) {
		t.Fatal("same principal and policy should have a stable fingerprint")
	}
	if stableFingerprint(base) == stableFingerprint(differentPolicy) {
		t.Fatal("different policy ARNs should produce different fingerprints")
	}

	report := NewReport()
	report.Add(base)
	report.Add(samePolicy)
	report.Add(differentPolicy)
	report.Normalize()

	if len(report.Findings) != 2 {
		t.Fatalf("expected duplicate principal-policy finding to merge while preserving distinct policy, got %d: %+v",
			len(report.Findings), report.Findings)
	}
}

func TestAWSIAMPolicyFindingDoesNotDependOnCredentialReportPresence(t *testing.T) {
	assessment := &cloud.AWSIAMAssessment{
		Provider:              cloud.ProviderAWS,
		AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
		Users: []cloud.AWSIAMUser{
			{
				UserName: "alice",
				ARN:      "arn:aws:iam::123456789012:user/alice",
				InlinePolicies: []cloud.AWSIAMInlinePolicy{
					{
						Name:     "admin",
						Document: awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`),
					},
				},
			},
		},
	}

	report := NewReport()
	RunAWSIAMChecks(&report, assessment)

	if len(report.Findings) != 1 || report.Findings[0].ID != "AWS-IAM004" {
		t.Fatalf("expected policy finding without credential report, got %+v", report.Findings)
	}
}

func TestAWSIAMPolicyTestHelpersAreDeterministic(t *testing.T) {
	coverage := awsIAMPolicyCoverageComplete()
	if coverage.Status != cloud.CoverageCompleted || coverage.Provider != cloud.ProviderAWS {
		t.Fatalf("unexpected test coverage fixture: %+v", coverage)
	}

	if ptrTime(time.Now()).IsZero() {
		t.Fatal("unexpected zero timestamp")
	}
}

func findAWSIAMPolicyAnalysisCoverage(report Report) (Coverage, bool) {
	for _, coverage := range report.Coverage {
		if coverage.Category == "iam_policy_analysis" {
			return coverage, true
		}
	}
	return Coverage{}, false
}

func TestAWSIAMPolicyAnalysisCoverageOutcomes(t *testing.T) {
	const cleanPolicy = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example/*"}}`
	const wildcardPolicy = `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`

	tests := []struct {
		name        string
		assessment  *cloud.AWSIAMAssessment
		wantStatus  CoverageStatus
		wantCount   int64
		wantMessage string
	}{
		{
			name: "completed clean policy",
			assessment: &cloud.AWSIAMAssessment{
				Provider:              cloud.ProviderAWS,
				AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
				Users: []cloud.AWSIAMUser{{
					UserName: "alice",
					InlinePolicies: []cloud.AWSIAMInlinePolicy{{
						Name:     "read-only",
						Document: awsIAMPolicyDocument(cleanPolicy),
					}},
				}},
			},
			wantStatus:  CoverageCompleted,
			wantCount:   1,
			wantMessage: "Assessed 1 of 1",
		},
		{
			name: "partial because attached policy cannot be resolved",
			assessment: &cloud.AWSIAMAssessment{
				Provider:              cloud.ProviderAWS,
				AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
				Users: []cloud.AWSIAMUser{{
					UserName: "alice",
					InlinePolicies: []cloud.AWSIAMInlinePolicy{{
						Name:     "admin",
						Document: awsIAMPolicyDocument(wildcardPolicy),
					}},
					AttachedPolicies: []cloud.AWSIAMAttachedPolicy{{
						ARN: "arn:aws:iam::123456789012:policy/missing",
					}},
				}},
			},
			wantStatus:  CoveragePartial,
			wantCount:   1,
			wantMessage: "Assessed 1 of 2",
		},
		{
			name: "malformed statement is excluded from assessed count",
			assessment: &cloud.AWSIAMAssessment{
				Provider:              cloud.ProviderAWS,
				AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
				Users: []cloud.AWSIAMUser{{
					UserName: "alice",
					InlinePolicies: []cloud.AWSIAMInlinePolicy{{
						Name:     "malformed",
						Document: awsIAMPolicyDocument(`{"Statement":{"Effect":"Allow"}}`),
					}},
				}},
			},
			wantStatus:  CoveragePartial,
			wantCount:   0,
			wantMessage: "Assessed 0 of 1",
		},
		{
			name: "no policies in completed inventory",
			assessment: &cloud.AWSIAMAssessment{
				Provider:              cloud.ProviderAWS,
				AuthorizationCoverage: awsIAMPolicyCoverageComplete(),
			},
			wantStatus:  CoverageNoData,
			wantCount:   0,
			wantMessage: "no inline or attached policies",
		},
		{
			name: "incomplete authorization inventory remains partial",
			assessment: &cloud.AWSIAMAssessment{
				Provider: cloud.ProviderAWS,
				AuthorizationCoverage: cloud.Coverage{
					Provider: cloud.ProviderAWS,
					Category: "iam_authorization_details",
					Status:   cloud.CoveragePartial,
					Message:  "Authorization pagination was interrupted.",
				},
			},
			wantStatus:  CoverageStatus(cloud.CoveragePartial),
			wantCount:   0,
			wantMessage: "pagination was interrupted",
		},
		{
			name: "empty authorization inventory remains no data",
			assessment: &cloud.AWSIAMAssessment{
				Provider: cloud.ProviderAWS,
				AuthorizationCoverage: cloud.Coverage{
					Provider: cloud.ProviderAWS,
					Category: "iam_authorization_details",
					Status:   cloud.CoverageNoData,
				},
			},
			wantStatus: CoverageStatus(cloud.CoverageNoData),
			wantCount:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewReport()
			RunAWSIAMChecks(&report, tt.assessment)

			coverage, found := findAWSIAMPolicyAnalysisCoverage(report)
			if !found {
				t.Fatal("expected iam_policy_analysis coverage record")
			}
			if coverage.Status != tt.wantStatus {
				t.Errorf("expected status %q, got %q: %s",
					tt.wantStatus, coverage.Status, coverage.Message)
			}
			if coverage.ResourceCount != tt.wantCount {
				t.Errorf("expected assessed resource count %d, got %d",
					tt.wantCount, coverage.ResourceCount)
			}
			if tt.wantMessage != "" &&
				!strings.Contains(strings.ToLower(coverage.Message), strings.ToLower(tt.wantMessage)) {
				t.Errorf("expected coverage message to contain %q, got %q",
					tt.wantMessage, coverage.Message)
			}
			if coverage.StartedAt.IsZero() || coverage.CompletedAt.IsZero() {
				t.Errorf("expected coverage timestamps, got %+v", coverage)
			}
			if coverage.CompletedAt.Before(coverage.StartedAt) {
				t.Errorf("coverage completion precedes start: %+v", coverage)
			}
		})
	}
}
