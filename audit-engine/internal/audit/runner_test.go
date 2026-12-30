package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/appsec"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type testAppSecScanner struct {
	availableCalls int
	scanCalls      int
}

func (s *testAppSecScanner) Name() string {
	return "test"
}

func (s *testAppSecScanner) Available(context.Context) bool {
	s.availableCalls++
	return false
}

func (s *testAppSecScanner) Scan(
	context.Context,
	appsec.ScannerConfig,
) (appsec.ScanResult, error) {
	s.scanCalls++
	return appsec.ScanResult{}, nil
}

type testCloudCollector struct {
	inventory cloud.Inventory
	err       error
	calls     int
}

func (c *testCloudCollector) Discover(
	_ context.Context,
	_ cloud.Config,
) (cloud.Inventory, error) {
	c.calls++
	return c.inventory, c.err
}

type testAWSCostAssessor struct {
	assessment cloud.AWSCostAssessment
	err        error
	accountID  string
	calls      int
}

func (a *testAWSCostAssessor) Assess(
	_ context.Context,
	accountID string,
) (cloud.AWSCostAssessment, error) {
	a.calls++
	a.accountID = accountID
	return a.assessment, a.err
}

type testAWSComputeOptimizerAssessor struct {
	assessment *cloud.AWSComputeOptimizerAssessment
	err        error
	accountID  string
	calls      int
}

type testAWSIAMAssessor struct {
	assessment *cloud.AWSIAMAssessment
	err        error
	accountID  string
	calls      int
}

func (a *testAWSIAMAssessor) Assess(
	_ context.Context,
	accountID string,
) (*cloud.AWSIAMAssessment, error) {
	a.calls++
	a.accountID = accountID
	return a.assessment, a.err
}

func (a *testAWSComputeOptimizerAssessor) Assess(
	_ context.Context,
	accountID string,
) (*cloud.AWSComputeOptimizerAssessment, error) {
	a.calls++
	a.accountID = accountID
	return a.assessment, a.err
}

func findModule(t *testing.T, report checks.Report, name string) checks.ModuleResult {
	t.Helper()

	for _, module := range report.Modules {
		if module.Name == name {
			return module
		}
	}

	t.Fatalf("module %q not found", name)
	return checks.ModuleResult{}
}

func TestRunWithoutCloudConfiguration(t *testing.T) {
	collector := &testCloudCollector{}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{TargetPath: "."},
	)

	if collector.calls != 0 {
		t.Fatalf("expected no cloud collector calls, got %d", collector.calls)
	}

	if report.CloudInventory != nil {
		t.Fatal("expected no cloud inventory when cloud discovery is not configured")
	}

	for _, module := range report.Modules {
		if module.Name == "cloud_discovery" {
			t.Fatal("cloud discovery module should not run without configuration")
		}
	}
}

func TestRunCloudOnlySkipsInfrastructureAndAppSec(t *testing.T) {
	scanner := &testAppSecScanner{}
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}

	report := Run(context.Background(), scanner, Config{
		CloudOnly:      true,
		CloudCollector: collector,
	})

	if collector.calls != 1 {
		t.Fatalf("expected one cloud discovery call, got %d", collector.calls)
	}
	if scanner.availableCalls != 0 || scanner.scanCalls != 0 {
		t.Fatalf("AppSec scanner should not run: Available=%d Scan=%d",
			scanner.availableCalls, scanner.scanCalls)
	}
	if report.CloudInventory == nil {
		t.Fatal("expected cloud inventory in cloud-only mode")
	}
	if report.CloudInventory.Provider != cloud.ProviderAWS {
		t.Fatalf("expected AWS inventory, got %q", report.CloudInventory.Provider)
	}
	for _, module := range report.Modules {
		if module.Name == "infrastructure" || module.Name == "appsec" {
			t.Fatalf("module %q should not run in cloud-only mode", module.Name)
		}
	}
}

func TestRunCloudDiscoverySuccess(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			ProjectID: "test-project",
			Resources: []cloud.Resource{
				{
					ID:        "projects/123",
					Name:      "test-project",
					Type:      "gcp.project",
					Provider:  cloud.ProviderGCP,
					ProjectID: "test-project",
				},
			},
			Coverage: []cloud.Coverage{
				{
					Provider:      cloud.ProviderGCP,
					Category:      "project_metadata",
					Status:        cloud.CoverageCompleted,
					ResourceCount: 1,
				},
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:     ".",
			CloudCollector: collector,
			CloudConfig: cloud.Config{
				ProjectID: "test-project",
			},
		},
	)

	if collector.calls != 1 {
		t.Fatalf("expected one cloud discovery call, got %d", collector.calls)
	}

	if report.CloudInventory == nil {
		t.Fatal("expected cloud inventory in report")
	}

	if report.ResourceGraph != nil {
		t.Error("expected no AWS resource graph for GCP discovery")
	}

	if report.CloudInventory.ProjectID != "test-project" {
		t.Errorf("expected project test-project, got %q",
			report.CloudInventory.ProjectID)
	}

	if len(report.CloudInventory.Resources) != 1 {
		t.Errorf("expected one resource, got %d",
			len(report.CloudInventory.Resources))
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected one coverage record, got %d", len(report.Coverage))
	}

	if report.Coverage[0].Category != "project_metadata" {
		t.Errorf("unexpected coverage category %q", report.Coverage[0].Category)
	}

	if report.Coverage[0].Status != checks.CoverageCompleted {
		t.Errorf("expected completed coverage, got %q", report.Coverage[0].Status)
	}

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed module, got %q", module.Status)
	}
}

func TestRunCloudDiscoveryWithCoverageGap(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			ProjectID: "test-project",
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderGCP,
					Category: "compute",
					Status:   cloud.CoveragePermissionDenied,
					Message:  "Permission denied",
				},
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector: collector,
			CloudConfig: cloud.Config{
				ProjectID: "test-project",
			},
		},
	)

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed discovery with coverage gaps, got %q",
			module.Status)
	}

	if !strings.Contains(module.Message, "coverage gaps") {
		t.Errorf("expected coverage-gap message, got %q", module.Message)
	}

	if len(report.Coverage) != 1 ||
		report.Coverage[0].Status != checks.CoveragePermissionDenied {
		t.Errorf("expected permission-denied coverage to be preserved: %+v",
			report.Coverage)
	}
}

func TestRunCloudDiscoveryErrorPreservesInventory(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			ProjectID: "test-project",
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderGCP,
					Category: "project_metadata",
					Status:   cloud.CoverageError,
					Message:  "Project metadata request failed",
				},
			},
		},
		err: errors.New("cloud API request failed"),
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector: collector,
			CloudConfig: cloud.Config{
				ProjectID: "test-project",
			},
		},
	)

	if report.CloudInventory == nil {
		t.Fatal("expected partial inventory to be preserved")
	}

	if report.CloudInventory.ProjectID != "test-project" {
		t.Errorf("expected project metadata to be preserved, got %q",
			report.CloudInventory.ProjectID)
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected coverage information to be preserved, got %d records",
			len(report.Coverage))
	}

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed module, got %q", module.Status)
	}

	if !strings.Contains(module.Message, "cloud API request failed") {
		t.Errorf("expected discovery error in module message, got %q", module.Message)
	}
}

func TestRunAWSCloudDiscoveryErrorPreservesResourceGraph(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Resources: []cloud.Resource{
				{
					ID:       "i-partial123",
					Name:     "partial-instance",
					Type:     "aws.ec2.instance",
					Provider: cloud.ProviderAWS,
					Region:   "eu-north-1",
					Properties: map[string]any{
						"state": "running",
					},
				},
			},
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderAWS,
					Category: "ec2_instances",
					Status:   cloud.CoverageError,
					Message:  "Pagination failed after partial results",
				},
			},
		},
		err: errors.New("cloud API pagination failed"),
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector: collector,
		},
	)

	if report.CloudInventory == nil {
		t.Fatal("expected partial AWS inventory to be preserved")
	}

	if report.ResourceGraph == nil {
		t.Fatal("expected resource graph from partial AWS inventory")
	}

	if report.ResourceGraph.Provider != cloud.ProviderAWS {
		t.Fatalf("expected AWS resource graph, got %q", report.ResourceGraph.Provider)
	}

	found := false
	for _, node := range report.ResourceGraph.Nodes {
		if node.ResourceID == "i-partial123" && node.State == "observed" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected partial EC2 instance to remain an observed graph node")
	}

	module := findModule(t, report, "cloud_discovery")
	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed discovery module, got %q", module.Status)
	}
}

func TestRunCloudProjectWithoutCollector(t *testing.T) {
	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudConfig: cloud.Config{
				ProjectID: "test-project",
			},
		},
	)

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed module, got %q", module.Status)
	}

	if report.CloudInventory != nil {
		t.Error("expected no inventory without a collector")
	}
}

func TestRunAWSCloudDiscoveryProducesPublicIPFinding(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Resources: []cloud.Resource{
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
			},
			Coverage: []cloud.Coverage{
				{
					Provider:      cloud.ProviderAWS,
					Category:      "ec2_instances",
					Status:        cloud.CoverageCompleted,
					ResourceCount: 1,
				},
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:     ".",
			CloudCollector: collector,
		},
	)

	if collector.calls != 1 {
		t.Fatalf("expected one collector call, got %d", collector.calls)
	}

	if report.CloudInventory == nil {
		t.Fatal("expected AWS inventory to be preserved")
	}

	if report.CloudInventory.Provider != cloud.ProviderAWS {
		t.Errorf("expected AWS provider, got %q", report.CloudInventory.Provider)
	}

	if report.CloudInventory.AccountID != "123456789012" {
		t.Errorf("unexpected account ID: %q", report.CloudInventory.AccountID)
	}

	if report.ResourceGraph == nil {
		t.Fatal("expected AWS resource graph in final report")
	}

	if report.ResourceGraph.Provider != cloud.ProviderAWS {
		t.Errorf("expected AWS resource graph, got %q", report.ResourceGraph.Provider)
	}

	if len(report.ResourceGraph.Nodes) == 0 {
		t.Error("expected AWS resource graph to contain observed nodes")
	}

	if len(report.CloudInventory.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d", len(report.CloudInventory.Resources))
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected 1 coverage entry, got %d", len(report.Coverage))
	}

	if report.Coverage[0].Provider != string(cloud.ProviderAWS) {
		t.Errorf("expected AWS coverage, got %q", report.Coverage[0].Provider)
	}

	if report.Coverage[0].Category != "ec2_instances" {
		t.Errorf("unexpected coverage category: %q", report.Coverage[0].Category)
	}

	var awsFinding *checks.Finding

	for i := range report.Findings {
		if report.Findings[i].ID == "AWS001" {
			awsFinding = &report.Findings[i]
			break
		}
	}

	if awsFinding == nil {
		t.Fatalf("expected AWS001 finding in final report, got %+v", report.Findings)
	}

	if awsFinding.Status != checks.StatusWarning {
		t.Errorf("expected AWS warning, got %q", awsFinding.Status)
	}

	if awsFinding.Asset != "i-0123456789abcdef0" {
		t.Errorf("unexpected finding asset: %q", awsFinding.Asset)
	}

	if awsFinding.Evidence["public_ip"] != "203.0.113.10" {
		t.Errorf("expected public IP evidence, got %v", awsFinding.Evidence["public_ip"])
	}

	if report.Summary.Warnings == 0 {
		t.Error("expected warning count in final report summary")
	}

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed cloud discovery, got %q", module.Status)
	}
}

func TestRunAWSComputeOptimizerAssessmentSuccess(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}

	accountID := "123456789012"
	instanceARN := "arn:aws:ec2:eu-north-1:123456789012:instance/i-0123456789abcdef0"
	instanceType := "m5.large"
	recommendedType := "m6i.large"
	instanceName := "production-api"

	assessor := &testAWSComputeOptimizerAssessor{
		assessment: &cloud.AWSComputeOptimizerAssessment{
			Provider:         cloud.ProviderAWS,
			AccountID:        accountID,
			Region:           "eu-north-1",
			EnrollmentStatus: "Active",
			Status:           cloud.CoverageCompleted,
			Recommendations: []cloud.AWSComputeOptimizerRecommendation{
				{
					AccountID:           &accountID,
					InstanceARN:         &instanceARN,
					InstanceName:        &instanceName,
					CurrentInstanceType: &instanceType,
					Finding:             "OVER_PROVISIONED",
					RecommendationOptions: []cloud.AWSComputeOptimizerOption{
						{
							Rank:            1,
							InstanceType:    &recommendedType,
							PerformanceRisk: 2,
						},
					},
				},
			},
			Coverage: cloud.Coverage{
				Provider:      cloud.ProviderAWS,
				Category:      "compute_optimizer_ec2",
				Status:        cloud.CoverageCompleted,
				ResourceCount: 1,
				Message:       "EC2 recommendations retrieved.",
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:                  ".",
			CloudCollector:              collector,
			AWSComputeOptimizerAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one Compute Optimizer assessment call, got %d", assessor.calls)
	}
	if assessor.accountID != accountID {
		t.Errorf("expected discovered account ID %q, got %q", accountID, assessor.accountID)
	}

	if report.AWSComputeOptimizerAssessment == nil {
		t.Fatal("expected Compute Optimizer assessment in report")
	}

	assessment := report.AWSComputeOptimizerAssessment
	if assessment.AccountID != accountID {
		t.Errorf("unexpected assessment account ID %q", assessment.AccountID)
	}
	if len(assessment.Recommendations) != 1 {
		t.Fatalf("expected one recommendation, got %d", len(assessment.Recommendations))
	}
	recommendation := assessment.Recommendations[0]
	if recommendation.InstanceName == nil || *recommendation.InstanceName != instanceName {
		t.Errorf("unexpected instance name: %+v", recommendation.InstanceName)
	}
	if recommendation.CurrentInstanceType == nil || *recommendation.CurrentInstanceType != instanceType {
		t.Errorf("unexpected current instance type: %+v", recommendation.CurrentInstanceType)
	}
	if len(recommendation.RecommendationOptions) != 1 ||
		recommendation.RecommendationOptions[0].InstanceType == nil ||
		*recommendation.RecommendationOptions[0].InstanceType != recommendedType {
		t.Errorf("unexpected recommendation options: %+v", recommendation.RecommendationOptions)
	}

	var optimizerCoverage *checks.Coverage
	for i := range report.Coverage {
		if report.Coverage[i].Category == "compute_optimizer_ec2" {
			optimizerCoverage = &report.Coverage[i]
			break
		}
	}
	if optimizerCoverage == nil {
		t.Fatal("expected Compute Optimizer coverage in report")
	}
	if optimizerCoverage.Status != checks.CoverageCompleted {
		t.Errorf("expected completed coverage, got %q", optimizerCoverage.Status)
	}
	if optimizerCoverage.ResourceCount != 1 {
		t.Errorf("expected one covered resource, got %d", optimizerCoverage.ResourceCount)
	}
	if assessment.Coverage.Category != optimizerCoverage.Category ||
		assessment.Coverage.Status != cloud.CoverageCompleted {
		t.Errorf("assessment coverage does not match report coverage: %+v / %+v",
			assessment.Coverage, *optimizerCoverage)
	}

	module := findModule(t, report, "aws_compute_optimizer")
	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed Compute Optimizer module, got %q", module.Status)
	}
}

func TestRunAWSComputeOptimizerAssessmentNilResult(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}
	assessor := &testAWSComputeOptimizerAssessor{}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:                  ".",
			CloudCollector:              collector,
			AWSComputeOptimizerAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one Compute Optimizer assessment call, got %d", assessor.calls)
	}
	if report.AWSComputeOptimizerAssessment == nil {
		t.Fatal("expected an error assessment when assessor returns nil")
	}
	if report.AWSComputeOptimizerAssessment.Status != cloud.CoverageError {
		t.Errorf("expected error assessment status, got %q",
			report.AWSComputeOptimizerAssessment.Status)
	}
	if report.AWSComputeOptimizerAssessment.Coverage.Status != cloud.CoverageError {
		t.Errorf("expected error coverage, got %q",
			report.AWSComputeOptimizerAssessment.Coverage.Status)
	}
	if !strings.Contains(report.AWSComputeOptimizerAssessment.Coverage.Message, "nil assessment") {
		t.Errorf("expected nil-assessment message, got %q",
			report.AWSComputeOptimizerAssessment.Coverage.Message)
	}

	module := findModule(t, report, "aws_compute_optimizer")
	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed module, got %q", module.Status)
	}
}

func TestRunAWSComputeOptimizerAssessmentPermissionDenied(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}

	accountID := "123456789012"
	instanceName := "production-api"
	assessor := &testAWSComputeOptimizerAssessor{
		assessment: &cloud.AWSComputeOptimizerAssessment{
			Provider:  cloud.ProviderAWS,
			AccountID: accountID,
			Status:    cloud.CoveragePermissionDenied,
			Recommendations: []cloud.AWSComputeOptimizerRecommendation{
				{InstanceName: &instanceName},
			},
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "compute_optimizer_ec2",
				Status:   cloud.CoveragePermissionDenied,
				Message:  "AccessDeniedException: not authorized.",
			},
		},
		err: errors.New("Compute Optimizer access denied"),
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector:              collector,
			AWSComputeOptimizerAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one Compute Optimizer assessment call, got %d", assessor.calls)
	}
	if report.AWSComputeOptimizerAssessment == nil {
		t.Fatal("expected assessment data to be preserved despite the error")
	}
	if report.AWSComputeOptimizerAssessment.Status != cloud.CoveragePermissionDenied {
		t.Errorf("expected permission_denied assessment, got %q",
			report.AWSComputeOptimizerAssessment.Status)
	}
	if len(report.AWSComputeOptimizerAssessment.Recommendations) != 1 {
		t.Errorf("expected partial recommendation data to be preserved, got %d",
			len(report.AWSComputeOptimizerAssessment.Recommendations))
	}

	var found bool
	for _, coverage := range report.Coverage {
		if coverage.Category == "compute_optimizer_ec2" {
			found = true
			if coverage.Status != checks.CoveragePermissionDenied {
				t.Errorf("expected permission_denied coverage, got %q", coverage.Status)
			}
			if !strings.Contains(coverage.Message, "AccessDeniedException") {
				t.Errorf("expected access-denied coverage message, got %q", coverage.Message)
			}
		}
	}
	if !found {
		t.Fatal("expected Compute Optimizer coverage")
	}

	module := findModule(t, report, "aws_compute_optimizer")
	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed Compute Optimizer module, got %q", module.Status)
	}
}

func TestRunAWSComputeOptimizerAssessorNotCalledForGCP(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			ProjectID: "test-project",
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderGCP,
					Category: "project_metadata",
					Status:   cloud.CoverageCompleted,
				},
			},
		},
	}

	assessor := &testAWSComputeOptimizerAssessor{}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector:              collector,
			CloudConfig:                 cloud.Config{ProjectID: "test-project"},
			AWSComputeOptimizerAssessor: assessor,
		},
	)

	if assessor.calls != 0 {
		t.Errorf("expected no Compute Optimizer assessment for GCP, got %d calls", assessor.calls)
	}
	if report.AWSComputeOptimizerAssessment != nil {
		t.Error("expected no Compute Optimizer assessment in a GCP report")
	}

	for _, module := range report.Modules {
		if module.Name == "aws_compute_optimizer" {
			t.Error("AWS Compute Optimizer module should not run for GCP")
		}
	}
}

func TestRunAWSCostAssessmentSuccess(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderAWS,
					Category: "ec2_instances",
					Status:   cloud.CoverageCompleted,
				},
			},
		},
	}

	savings := 12.50
	currency := "USD"
	recommendationID := "rec-123"
	resourceID := "i-0123456789abcdef0"

	assessor := &testAWSCostAssessor{
		assessment: cloud.AWSCostAssessment{
			Provider:         cloud.ProviderAWS,
			AccountID:        "123456789012",
			Region:           "us-east-1",
			EnrollmentStatus: "Active",
			Status:           cloud.CoverageCompleted,
			Recommendations: []cloud.AWSCostRecommendation{
				{
					RecommendationID:        &recommendationID,
					ResourceID:              &resourceID,
					EstimatedMonthlySavings: &savings,
					CurrencyCode:            &currency,
				},
			},
			Coverage: cloud.Coverage{
				Provider:      cloud.ProviderAWS,
				Category:      "cost_optimization_hub",
				Status:        cloud.CoverageCompleted,
				ResourceCount: 1,
				Message:       "Cost recommendations retrieved.",
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:      ".",
			CloudCollector:  collector,
			AWSCostAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one cost assessment call, got %d", assessor.calls)
	}
	if assessor.accountID != "123456789012" {
		t.Errorf("expected discovered account ID to be passed, got %q",
			assessor.accountID)
	}

	if report.AWSCostAssessment == nil {
		t.Fatal("expected AWS cost assessment in report")
	}

	assessment := report.AWSCostAssessment
	if assessment.AccountID != "123456789012" {
		t.Errorf("unexpected assessment account ID %q", assessment.AccountID)
	}
	if len(assessment.Recommendations) != 1 {
		t.Fatalf("expected one recommendation, got %d",
			len(assessment.Recommendations))
	}
	if assessment.Recommendations[0].RecommendationID == nil ||
		*assessment.Recommendations[0].RecommendationID != recommendationID {
		t.Errorf("unexpected recommendation ID: %+v",
			assessment.Recommendations[0].RecommendationID)
	}
	if assessment.Recommendations[0].EstimatedMonthlySavings == nil ||
		*assessment.Recommendations[0].EstimatedMonthlySavings != savings {
		t.Errorf("unexpected monthly savings: %+v",
			assessment.Recommendations[0].EstimatedMonthlySavings)
	}

	var costCoverage *checks.Coverage
	for i := range report.Coverage {
		if report.Coverage[i].Category == "cost_optimization_hub" {
			costCoverage = &report.Coverage[i]
			break
		}
	}
	if costCoverage == nil {
		t.Fatal("expected Cost Optimization Hub coverage in report")
	}
	if costCoverage.Status != checks.CoverageCompleted {
		t.Errorf("expected completed cost coverage, got %q",
			costCoverage.Status)
	}
	if assessment.Coverage.Status != cloud.CoverageCompleted ||
		assessment.Coverage.Category != costCoverage.Category ||
		assessment.Coverage.ResourceCount != costCoverage.ResourceCount {
		t.Errorf("assessment coverage does not match report coverage: assessment=%+v report=%+v",
			assessment.Coverage, *costCoverage)
	}

	module := findModule(t, report, "aws_cost_optimization")
	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed cost module, got %q", module.Status)
	}
}

func TestRunAWSCostAssessmentNotConfigured(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}

	assessor := &testAWSCostAssessor{
		assessment: cloud.AWSCostAssessment{
			Provider:         cloud.ProviderAWS,
			AccountID:        "123456789012",
			Region:           "us-east-1",
			EnrollmentStatus: "Inactive",
			Status:           cloud.CoverageNotConfigured,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "cost_optimization_hub",
				Status:   cloud.CoverageNotConfigured,
				Message:  "Cost Optimization Hub is not enabled for this account.",
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector:  collector,
			AWSCostAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one cost assessment call, got %d", assessor.calls)
	}

	if report.AWSCostAssessment == nil {
		t.Fatal("expected cost assessment to be preserved")
	}

	if report.AWSCostAssessment.Status != cloud.CoverageNotConfigured {
		t.Errorf("expected not_configured assessment, got %q",
			report.AWSCostAssessment.Status)
	}

	if len(report.AWSCostAssessment.Recommendations) != 0 {
		t.Errorf("expected no recommendations, got %d",
			len(report.AWSCostAssessment.Recommendations))
	}

	var found bool
	for _, coverage := range report.Coverage {
		if coverage.Category == "cost_optimization_hub" {
			found = true
			if coverage.Status != checks.CoverageNotConfigured {
				t.Errorf("expected not_configured coverage, got %q",
					coverage.Status)
			}
		}
	}
	if !found {
		t.Fatal("expected Cost Optimization Hub coverage")
	}

	module := findModule(t, report, "aws_cost_optimization")
	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected non-fatal completed module, got %q", module.Status)
	}
}

func TestRunAWSCostAssessmentPermissionDenied(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}

	assessor := &testAWSCostAssessor{
		assessment: cloud.AWSCostAssessment{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Status:    cloud.CoveragePermissionDenied,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "cost_optimization_hub",
				Status:   cloud.CoveragePermissionDenied,
				Message:  "AccessDeniedException: not authorized.",
			},
		},
		err: errors.New("Cost Optimization Hub access denied"),
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector:  collector,
			AWSCostAssessor: assessor,
		},
	)

	if assessor.calls != 1 {
		t.Fatalf("expected one cost assessment call, got %d", assessor.calls)
	}

	if report.AWSCostAssessment == nil {
		t.Fatal("expected assessment data to be preserved despite the error")
	}

	if report.AWSCostAssessment.Status != cloud.CoveragePermissionDenied {
		t.Errorf("expected permission_denied assessment, got %q",
			report.AWSCostAssessment.Status)
	}

	var found bool
	for _, coverage := range report.Coverage {
		if coverage.Category == "cost_optimization_hub" {
			found = true
			if coverage.Status != checks.CoveragePermissionDenied {
				t.Errorf("expected permission_denied coverage, got %q",
					coverage.Status)
			}
			if !strings.Contains(coverage.Message, "AccessDeniedException") {
				t.Errorf("expected access-denied message, got %q",
					coverage.Message)
			}
		}
	}
	if !found {
		t.Fatal("expected Cost Optimization Hub coverage")
	}

	module := findModule(t, report, "aws_cost_optimization")
	if module.Status != checks.ModuleFailed {
		t.Errorf("expected failed cost module for permission denial, got %q",
			module.Status)
	}
}

func TestRunAWSCostAssessorNotCalledForGCP(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			ProjectID: "test-project",
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderGCP,
					Category: "project_metadata",
					Status:   cloud.CoverageCompleted,
				},
			},
		},
	}

	assessor := &testAWSCostAssessor{}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			CloudCollector:  collector,
			CloudConfig:     cloud.Config{ProjectID: "test-project"},
			AWSCostAssessor: assessor,
		},
	)

	if assessor.calls != 0 {
		t.Errorf("expected no AWS cost assessment for GCP, got %d calls",
			assessor.calls)
	}

	if report.AWSCostAssessment != nil {
		t.Error("expected no AWS cost assessment in a GCP report")
	}

	for _, module := range report.Modules {
		if module.Name == "aws_cost_optimization" {
			t.Error("AWS cost optimization module should not run for GCP")
		}
	}
}

func TestRunAWSCloudDiscoveryCoverageGapSuppressesFinding(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider: cloud.ProviderAWS,
			Resources: []cloud.Resource{
				{
					ID:       "i-partial",
					Name:     "partially-discovered-server",
					Type:     "aws.ec2.instance",
					Provider: cloud.ProviderAWS,
					Properties: map[string]any{
						"public_ip": "203.0.113.10",
					},
				},
			},
			Coverage: []cloud.Coverage{
				{
					Provider: cloud.ProviderAWS,
					Category: "ec2_instances",
					Status:   cloud.CoveragePartial,
					Message:  "Some EC2 instances could not be collected",
				},
			},
		},
	}

	report := Run(
		context.Background(),
		&testAppSecScanner{},
		Config{
			TargetPath:     ".",
			CloudCollector: collector,
		},
	)

	for _, finding := range report.Findings {
		if finding.ID == "AWS001" {
			t.Errorf("AWS001 should be suppressed for partial coverage: %+v", finding)
		}
	}

	if report.CloudInventory == nil {
		t.Fatal("expected partial AWS inventory to be preserved")
	}

	if len(report.CloudInventory.Resources) != 1 {
		t.Errorf("expected partial resource to be preserved, got %d",
			len(report.CloudInventory.Resources))
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected coverage information, got %d entries", len(report.Coverage))
	}

	if report.Coverage[0].Status != checks.CoveragePartial {
		t.Errorf("expected partial coverage, got %q", report.Coverage[0].Status)
	}

	module := findModule(t, report, "cloud_discovery")

	if module.Status != checks.ModuleCompleted {
		t.Errorf("expected discovery module completed despite coverage gap, got %q",
			module.Status)
	}

	if !strings.Contains(module.Message, "coverage gaps") {
		t.Errorf("expected coverage gap message, got %q", module.Message)
	}
}

func TestRunAWSIAMAssessmentSuccess(t *testing.T) {
	generatedAt := time.Now().UTC()
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}
	assessor := &testAWSIAMAssessor{
		assessment: &cloud.AWSIAMAssessment{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Status:    cloud.CoverageCompleted,
			IdentityCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_account_identity",
				Status: cloud.CoverageCompleted, ResourceCount: 1,
			},
			AuthorizationCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_authorization_details",
				Status: cloud.CoverageCompleted, ResourceCount: 2,
			},
			SummaryCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_account_summary",
				Status: cloud.CoverageCompleted, ResourceCount: 3,
			},
			CredentialReportCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_credential_report",
				Status: cloud.CoverageCompleted, ResourceCount: 1,
			},
			CredentialReport: &cloud.AWSIAMCredentialReport{
				GeneratedAt: &generatedAt,
				Freshness: cloud.AWSIAMEvidenceFreshness{
					Status:      cloud.AWSIAMEvidenceFreshnessFresh,
					EvaluatedAt: generatedAt,
				},
				Users: []cloud.AWSIAMCredentialIdentity{{
					UserName:         "<root_account>",
					ARN:              "arn:aws:iam::123456789012:root",
					MFAActive:        "false",
					AccessKey1Active: "true",
					AccessKey2Active: "false",
				}},
			},
			PasswordPolicyCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_password_policy",
				Status:  cloud.CoverageNotConfigured,
				Message: "No account password policy is configured.",
			},
		},
	}

	report := Run(context.Background(), &testAppSecScanner{}, Config{
		TargetPath:     ".",
		CloudCollector: collector,
		AWSIAMAssessor: assessor,
	})

	if assessor.calls != 1 || assessor.accountID != "123456789012" {
		t.Fatalf("unexpected IAM assessor invocation: calls=%d account=%q",
			assessor.calls, assessor.accountID)
	}
	if report.AWSIAMAssessment == nil {
		t.Fatal("expected AWS IAM assessment in report")
	}
	foundIAMFindings := map[string]bool{}
	for _, finding := range report.Findings {
		if finding.ID == "AWS-IAM001" || finding.ID == "AWS-IAM002" {
			foundIAMFindings[finding.ID] = true
		}
	}
	if !foundIAMFindings["AWS-IAM001"] || !foundIAMFindings["AWS-IAM002"] {
		t.Errorf("runner did not emit expected root IAM findings: %+v", report.Findings)
	}
	if len(report.Coverage) != 6 {
		t.Fatalf("expected six IAM coverage records, got %d", len(report.Coverage))
	}
	expectedCoverage := map[string]checks.CoverageStatus{
		"iam_account_identity":      checks.CoverageCompleted,
		"iam_authorization_details": checks.CoverageCompleted,
		"iam_account_summary":       checks.CoverageCompleted,
		"iam_credential_report":     checks.CoverageCompleted,
		"iam_password_policy":       checks.CoverageNotConfigured,
		"iam_policy_analysis":       checks.CoverageNoData,
	}
	for category, expectedStatus := range expectedCoverage {
		found := false
		for _, coverage := range report.Coverage {
			if coverage.Category != category {
				continue
			}
			found = true
			if coverage.Status != expectedStatus {
				t.Errorf("%s status = %q, want %q", category, coverage.Status, expectedStatus)
			}
			if category == "iam_password_policy" &&
				coverage.Message != "No account password policy is configured." {
				t.Errorf("unexpected password-policy coverage message: %q", coverage.Message)
			}
			break
		}
		if !found {
			t.Errorf("missing coverage record for %s", category)
		}
	}
	if module := findModule(t, report, "aws_iam"); module.Status != checks.ModuleCompleted {
		t.Errorf("expected completed IAM module, got %q: %s", module.Status, module.Message)
	}
}

func TestRunAWSIAMAssessmentPreservesPartialCoverage(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}
	assessor := &testAWSIAMAssessor{
		assessment: &cloud.AWSIAMAssessment{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Status:    cloud.CoveragePartial,
			IdentityCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_account_identity",
				Status: cloud.CoverageCompleted, ResourceCount: 1,
			},
			AuthorizationCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_authorization_details",
				Status: cloud.CoveragePartial, ResourceCount: 2,
				Message: "A later authorization page could not be retrieved.",
			},
			SummaryCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_account_summary",
				Status: cloud.CoverageCompleted,
			},
			CredentialReportCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_credential_report",
				Status:  cloud.CoveragePartial,
				Message: "Credential report evidence is incomplete.",
			},
			PasswordPolicyCoverage: cloud.Coverage{
				Provider: cloud.ProviderAWS, Category: "iam_password_policy",
				Status:  cloud.CoverageNotConfigured,
				Message: "No account password policy is configured.",
			},
			Users: []cloud.AWSIAMUser{{UserName: "evidence-user"}},
		},
	}

	report := Run(context.Background(), &testAppSecScanner{}, Config{
		TargetPath:     ".",
		CloudCollector: collector,
		AWSIAMAssessor: assessor,
	})

	if report.AWSIAMAssessment == nil || len(report.AWSIAMAssessment.Users) != 1 {
		t.Fatal("expected partial IAM identity evidence to be preserved")
	}
	if report.AWSIAMAssessment.AuthorizationCoverage.Status != cloud.CoveragePartial {
		t.Fatalf("expected partial authorization status, got %q",
			report.AWSIAMAssessment.AuthorizationCoverage.Status)
	}
	found := false
	for _, coverage := range report.Coverage {
		if coverage.Category == "iam_authorization_details" {
			found = coverage.Status == checks.CoveragePartial &&
				strings.Contains(coverage.Message, "later authorization page")
		}
	}
	if !found {
		t.Error("expected partial authorization coverage and its explanation in report")
	}
	credentialReportFound := false
	for _, coverage := range report.Coverage {
		if coverage.Category == "iam_credential_report" {
			credentialReportFound = coverage.Status == checks.CoveragePartial &&
				strings.Contains(coverage.Message, "Credential report evidence is incomplete.")
		}
	}
	if !credentialReportFound {
		t.Error("expected partial credential-report coverage and its explanation in report")
	}
	if module := findModule(t, report, "aws_iam"); module.Status != checks.ModuleCompleted {
		t.Errorf("partial assessment should remain completed with a coverage gap, got %q",
			module.Status)
	}
}

func TestRunAWSIAMAssessmentNilResult(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
		},
	}
	assessor := &testAWSIAMAssessor{}

	report := Run(context.Background(), &testAppSecScanner{}, Config{
		TargetPath:     ".",
		CloudCollector: collector,
		AWSIAMAssessor: assessor,
	})

	if report.AWSIAMAssessment == nil {
		t.Fatal("expected synthesized IAM error assessment")
	}
	if len(report.Coverage) != 6 {
		t.Fatalf("expected six IAM coverage records, got %d", len(report.Coverage))
	}
	for _, coverage := range report.Coverage {
		if coverage.Status != checks.CoverageError {
			t.Errorf("expected error coverage for %s, got %q", coverage.Category, coverage.Status)
		}
	}
	if module := findModule(t, report, "aws_iam"); module.Status != checks.ModuleFailed {
		t.Errorf("expected failed IAM module for nil result, got %q", module.Status)
	}
}

func TestRunAWSIAMAssessorNotCalledForGCP(t *testing.T) {
	collector := &testCloudCollector{
		inventory: cloud.Inventory{
			Provider:  cloud.ProviderGCP,
			AccountID: "gcp-project",
		},
	}
	assessor := &testAWSIAMAssessor{}

	_ = Run(context.Background(), &testAppSecScanner{}, Config{
		TargetPath:     ".",
		CloudCollector: collector,
		AWSIAMAssessor: assessor,
	})

	if assessor.calls != 0 {
		t.Errorf("AWS IAM assessor must not run for GCP, got %d calls", assessor.calls)
	}
}
