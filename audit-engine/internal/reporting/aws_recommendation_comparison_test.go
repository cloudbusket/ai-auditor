package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

const (
	testAWSAccountID = "123456789012"
	testAWSRegion    = "eu-north-1"
	testInstanceID   = "i-0233ef4cce0f88d4a"
	testInstanceARN  = "arn:aws:ec2:eu-north-1:123456789012:instance/i-0233ef4cce0f88d4a"
)

func comparisonFixture() (*cloud.AWSCostAssessment, *cloud.AWSComputeOptimizerAssessment) {
	costSavings := 1.19
	costPercentage := 15.0
	currency := "USD"
	resourceID := testInstanceID
	resourceARN := testInstanceARN
	region := testAWSRegion
	currentType := "c7i-flex.large"
	currentSummary := "c7i-flex.large"
	costRecommendedType := "Ec2Instance"
	costRecommendedSummary := "c7g.large"
	optimizerRecommendedType := "c7i-flex.large"
	accountID := testAWSAccountID

	costRefresh := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	optimizerRefresh := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)

	cost := &cloud.AWSCostAssessment{
		AccountID: testAWSAccountID,
		Region:    "us-east-1", // Cost Optimization Hub API endpoint region.
		Recommendations: []cloud.AWSCostRecommendation{
			{
				AccountID:                  &accountID,
				ResourceID:                 &resourceID,
				ResourceARN:                &resourceARN,
				Region:                     &region,
				CurrentResourceType:        &costRecommendedType,
				CurrentResourceSummary:     &currentSummary,
				RecommendedResourceType:    &costRecommendedType,
				RecommendedResourceSummary: &costRecommendedSummary,
				EstimatedMonthlySavings:    &costSavings,
				EstimatedSavingsPercentage: &costPercentage,
				CurrencyCode:               &currency,
				LastRefreshTimestamp:       &costRefresh,
			},
		},
	}

	optimizerSavings := &cloud.AWSComputeOptimizerSavings{
		Currency:                  "USD",
		EstimatedMonthlySavings:   0,
		SavingsOpportunityPercent: 0,
	}
	optimizer := &cloud.AWSComputeOptimizerAssessment{
		AccountID: testAWSAccountID,
		Region:    testAWSRegion,
		Recommendations: []cloud.AWSComputeOptimizerRecommendation{
			{
				AccountID:            &accountID,
				InstanceARN:          &resourceARN,
				CurrentInstanceType:  &currentType,
				LastRefreshTimestamp: &optimizerRefresh,
				RecommendationOptions: []cloud.AWSComputeOptimizerOption{
					{
						Rank:               1,
						InstanceType:       &optimizerRecommendedType,
						SavingsOpportunity: optimizerSavings,
					},
				},
			},
		},
	}

	return cost, optimizer
}

func TestCompareAWSRecommendationsReportsSourceDisagreement(t *testing.T) {
	cost, optimizer := comparisonFixture()

	comparisons := compareAWSRecommendations(cost, optimizer)
	if len(comparisons) != 1 {
		t.Fatalf("comparison count = %d, want 1", len(comparisons))
	}

	got := comparisons[0]

	if got.InstanceID != testInstanceID {
		t.Errorf("instance ID = %q, want %q", got.InstanceID, testInstanceID)
	}
	if got.CurrentType != "c7i-flex.large" {
		t.Errorf("current instance type = %q, want c7i-flex.large", got.CurrentType)
	}
	if got.CostRecommendedType != "c7g.large" {
		t.Errorf("Cost Optimization Hub type = %q, want c7g.large", got.CostRecommendedType)
	}
	if got.OptimizerRecommendedType != "c7i-flex.large" {
		t.Errorf("Compute Optimizer type = %q, want c7i-flex.large", got.OptimizerRecommendedType)
	}
	if !strings.Contains(got.Result, "Source disagreement") {
		t.Errorf("comparison result does not identify disagreement: %q", got.Result)
	}
	if got.CostSavings != "1.19 USD" {
		t.Errorf("Cost Optimization Hub savings = %q, want 1.19 USD", got.CostSavings)
	}
	if got.CostSavingsPercent != "15.00%" {
		t.Errorf("Cost Optimization Hub percentage = %q, want 15.00%%", got.CostSavingsPercent)
	}
	if got.OptimizerSavings != "0.00 USD" {
		t.Errorf("Compute Optimizer savings = %q, want 0.00 USD", got.OptimizerSavings)
	}
	if got.OptimizerSavingsPercent != "0.00%" {
		t.Errorf("Compute Optimizer percentage = %q, want 0.00%%", got.OptimizerSavingsPercent)
	}
	if got.CostRefresh != "25 Dec 2026 18:00:00 UTC" {
		t.Errorf("Cost Optimization Hub refresh = %q", got.CostRefresh)
	}
	if got.OptimizerRefresh != "27 Dec 2026 00:00:00 UTC" {
		t.Errorf("Compute Optimizer refresh = %q", got.OptimizerRefresh)
	}
}

func TestCompareAWSRecommendationsUsesResourceTypeFallbacks(t *testing.T) {
	t.Run("summary missing uses resource type", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		cost.Recommendations[0].CurrentResourceSummary = nil
		cost.Recommendations[0].RecommendedResourceSummary = nil

		comparisons := compareAWSRecommendations(cost, optimizer)
		if len(comparisons) != 1 {
			t.Fatalf("comparison count = %d, want 1", len(comparisons))
		}
		got := comparisons[0]
		if got.CurrentType != "Ec2Instance" {
			t.Errorf("current type fallback = %q, want Ec2Instance", got.CurrentType)
		}
		if got.CostRecommendedType != "Ec2Instance" {
			t.Errorf("recommended type fallback = %q, want Ec2Instance", got.CostRecommendedType)
		}
		if !strings.Contains(got.Result, "Source disagreement") {
			t.Errorf("result = %q, want source disagreement", got.Result)
		}
	})

	t.Run("missing summary and type is incomplete", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		cost.Recommendations[0].RecommendedResourceSummary = nil
		cost.Recommendations[0].RecommendedResourceType = nil

		comparisons := compareAWSRecommendations(cost, optimizer)
		if len(comparisons) != 1 {
			t.Fatalf("comparison count = %d, want 1", len(comparisons))
		}
		got := comparisons[0]
		if got.CostRecommendedType != "Not provided" {
			t.Errorf("Cost recommendation = %q, want Not provided", got.CostRecommendedType)
		}
		if !strings.Contains(got.Result, "Comparison incomplete") {
			t.Errorf("result = %q, want comparison incomplete", got.Result)
		}
	})
}

func TestCompareAWSRecommendationsReportsAlignment(t *testing.T) {
	cost, optimizer := comparisonFixture()
	alignedType := "c7g.large"
	optimizer.Recommendations[0].RecommendationOptions[0].InstanceType = &alignedType

	comparisons := compareAWSRecommendations(cost, optimizer)
	if len(comparisons) != 1 {
		t.Fatalf("comparison count = %d, want 1", len(comparisons))
	}
	if !strings.Contains(comparisons[0].Result, "Aligned") {
		t.Errorf("result = %q, want aligned status", comparisons[0].Result)
	}
}

func TestCompareAWSRecommendationsRejectsDifferentAccountOrRegion(t *testing.T) {
	tests := []struct {
		name    string
		account string
		region  string
	}{
		{name: "different account", account: "999999999999", region: testAWSRegion},
		{name: "different region", account: testAWSAccountID, region: "us-east-1"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cost, optimizer := comparisonFixture()
			optimizer.AccountID = test.account
			optimizer.Region = test.region

			if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
				t.Fatalf("comparison count = %d, want 0", len(got))
			}
		})
	}
}

func TestCompareAWSRecommendationsRejectsMissingOrConflictingIdentity(t *testing.T) {
	t.Run("missing Compute Optimizer ARN", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		optimizer.Recommendations[0].InstanceARN = nil

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})

	t.Run("conflicting Cost Optimization Hub resource ID and ARN", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		conflictingID := "i-0123456789abcdef0"
		cost.Recommendations[0].ResourceID = &conflictingID

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})

	t.Run("invalid Compute Optimizer ARN", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		invalidARN := "arn:aws:ec2:eu-north-1:123456789012:volume/vol-0123456789abcdef0"
		optimizer.Recommendations[0].InstanceARN = &invalidARN

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})
}

func TestCompareAWSRecommendationsRejectsAmbiguousDuplicates(t *testing.T) {
	t.Run("duplicate Cost Optimization Hub recommendation", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		cost.Recommendations = append(cost.Recommendations, cost.Recommendations[0])

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})

	t.Run("duplicate Compute Optimizer recommendation", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		optimizer.Recommendations = append(optimizer.Recommendations, optimizer.Recommendations[0])

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})

	t.Run("duplicate rank one options", func(t *testing.T) {
		cost, optimizer := comparisonFixture()
		optimizer.Recommendations[0].RecommendationOptions = append(
			optimizer.Recommendations[0].RecommendationOptions,
			optimizer.Recommendations[0].RecommendationOptions[0],
		)

		if got := compareAWSRecommendations(cost, optimizer); len(got) != 0 {
			t.Fatalf("comparison count = %d, want 0", len(got))
		}
	})
}

func TestRenderHTMLIncludesAWSRecommendationComparison(t *testing.T) {
	cost, optimizer := comparisonFixture()

	report := checks.NewReport()
	report.AWSCostAssessment = cost
	report.AWSComputeOptimizerAssessment = optimizer

	output, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	html := string(output)
	for _, expected := range []string{
		"Recommendation Source Comparison",
		"Cost Optimization Hub recommends c7g.large",
		"Compute Optimizer rank 1 recommends c7i-flex.large",
		"1.19 USD",
		"15.00%",
		"0.00 USD",
		"25 Dec 2026 18:00:00 UTC",
		"27 Dec 2026 00:00:00 UTC",
		"Detailed Findings",
	} {
		if !strings.Contains(html, expected) {
			t.Errorf("rendered HTML does not contain %q", expected)
		}
	}
}
