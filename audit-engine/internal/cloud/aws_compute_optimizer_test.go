package cloud

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	computeoptimizer "github.com/aws/aws-sdk-go-v2/service/computeoptimizer"
	computetypes "github.com/aws/aws-sdk-go-v2/service/computeoptimizer/types"
	"github.com/aws/smithy-go"
)

type mockAWSComputeOptimizer struct {
	enrollmentOutput     *computeoptimizer.GetEnrollmentStatusOutput
	enrollmentError      error
	recommendations      []*computeoptimizer.GetEC2InstanceRecommendationsOutput
	recommendationErrors []error

	enrollmentCalls      int
	recommendationCalls  int
	enrollmentInputs     []*computeoptimizer.GetEnrollmentStatusInput
	recommendationInputs []*computeoptimizer.GetEC2InstanceRecommendationsInput
}

func (m *mockAWSComputeOptimizer) GetEnrollmentStatus(
	_ context.Context,
	input *computeoptimizer.GetEnrollmentStatusInput,
	_ ...func(*computeoptimizer.Options),
) (*computeoptimizer.GetEnrollmentStatusOutput, error) {
	m.enrollmentCalls++
	m.enrollmentInputs = append(m.enrollmentInputs, input)
	return m.enrollmentOutput, m.enrollmentError
}

func (m *mockAWSComputeOptimizer) GetEC2InstanceRecommendations(
	_ context.Context,
	input *computeoptimizer.GetEC2InstanceRecommendationsInput,
	_ ...func(*computeoptimizer.Options),
) (*computeoptimizer.GetEC2InstanceRecommendationsOutput, error) {
	m.recommendationCalls++
	m.recommendationInputs = append(m.recommendationInputs, input)

	index := m.recommendationCalls - 1
	if index < len(m.recommendationErrors) && m.recommendationErrors[index] != nil {
		return nil, m.recommendationErrors[index]
	}
	if index >= len(m.recommendations) {
		return nil, errors.New("unexpected GetEC2InstanceRecommendations call")
	}
	return m.recommendations[index], nil
}

func TestAWSComputeOptimizerAssessActiveWithPagination(t *testing.T) {
	const accountID = "123456789012"
	next := "page-2"
	otherAccount := "999999999999"
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	mock := &mockAWSComputeOptimizer{
		enrollmentOutput: &computeoptimizer.GetEnrollmentStatusOutput{
			Status: computetypes.StatusActive,
		},
		recommendations: []*computeoptimizer.GetEC2InstanceRecommendationsOutput{
			{
				InstanceRecommendations: []computetypes.InstanceRecommendation{
					{
						AccountId:              aws.String(accountID),
						InstanceArn:            aws.String("arn:aws:ec2:eu-north-1:123456789012:instance/i-123"),
						InstanceName:           aws.String("web-01"),
						CurrentInstanceType:    aws.String("t3.large"),
						Finding:                computetypes.Finding("OVER_PROVISIONED"),
						CurrentPerformanceRisk: computetypes.CurrentPerformanceRisk("Low"),
						InstanceState:          computetypes.InstanceState("running"),
						LastRefreshTimestamp:   &now,
						FindingReasonCodes: []computetypes.InstanceRecommendationFindingReasonCode{
							computetypes.InstanceRecommendationFindingReasonCode("CPUOverprovisioned"),
						},
						UtilizationMetrics: []computetypes.UtilizationMetric{
							{
								Name:      computetypes.MetricName("CPU"),
								Statistic: computetypes.MetricStatistic("Maximum"),
								Value:     37.5,
							},
						},
						RecommendationOptions: []computetypes.InstanceRecommendationOption{
							{
								Rank:            1,
								InstanceType:    aws.String("t3.medium"),
								MigrationEffort: computetypes.MigrationEffort("VeryLow"),
								PerformanceRisk: 1.2,
								SavingsOpportunity: &computetypes.SavingsOpportunity{
									EstimatedMonthlySavings: &computetypes.EstimatedMonthlySavings{
										Currency: computetypes.Currency("USD"),
										Value:    18.75,
									},
									SavingsOpportunityPercentage: 25,
								},
								SavingsOpportunityAfterDiscounts: &computetypes.InstanceSavingsOpportunityAfterDiscounts{
									EstimatedMonthlySavings: &computetypes.InstanceEstimatedMonthlySavings{
										Currency: computetypes.Currency("USD"),
										Value:    12.50,
									},
									SavingsOpportunityPercentage: 17,
								},
								ProjectedUtilizationMetrics: []computetypes.UtilizationMetric{
									{
										Name:      computetypes.MetricName("CPU"),
										Statistic: computetypes.MetricStatistic("Maximum"),
										Value:     61,
									},
								},
							},
						},
					},
					{
						AccountId:    aws.String(otherAccount),
						InstanceName: aws.String("must-be-filtered"),
					},
					{
						InstanceName: aws.String("missing-account-must-be-filtered"),
					},
				},
				NextToken: &next,
			},
			{
				InstanceRecommendations: []computetypes.InstanceRecommendation{
					{
						AccountId:           aws.String(accountID),
						InstanceName:        aws.String("db-01"),
						CurrentInstanceType: aws.String("m6i.large"),
					},
				},
			},
		},
	}

	collector := &AWSComputeOptimizerCollector{
		Client:   mock,
		Region:   " eu-north-1 ",
		PageSize: 25,
	}

	got, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() error = %v", err)
	}

	if got.Status != CoverageCompleted {
		t.Fatalf("Status = %q, want %q", got.Status, CoverageCompleted)
	}
	if got.Provider != ProviderAWS || got.Region != "eu-north-1" {
		t.Fatalf("unexpected provider/region: %#v", got)
	}
	if got.EnrollmentStatus != "Active" {
		t.Fatalf("EnrollmentStatus = %q, want Active", got.EnrollmentStatus)
	}
	if len(got.Recommendations) != 2 {
		t.Fatalf("recommendation count = %d, want 2", len(got.Recommendations))
	}
	if mock.enrollmentCalls != 1 || mock.recommendationCalls != 2 {
		t.Fatalf("API calls: enrollment=%d recommendations=%d",
			mock.enrollmentCalls, mock.recommendationCalls)
	}
	if got.Coverage.Category != "compute_optimizer_ec2" ||
		got.Coverage.ResourceCount != 2 {
		t.Fatalf("unexpected coverage: %#v", got.Coverage)
	}

	first := got.Recommendations[0]
	if aws.ToString(first.InstanceName) != "web-01" {
		t.Fatalf("first instance name = %q", aws.ToString(first.InstanceName))
	}
	if first.Finding != "OVER_PROVISIONED" {
		t.Fatalf("Finding = %q", first.Finding)
	}
	if len(first.FindingReasonCodes) != 1 ||
		first.FindingReasonCodes[0] != "CPUOverprovisioned" {
		t.Fatalf("unexpected finding reason codes: %#v", first.FindingReasonCodes)
	}
	if first.LastRefreshTimestamp == nil || !first.LastRefreshTimestamp.Equal(now) {
		t.Fatalf("LastRefreshTimestamp = %v, want %v", first.LastRefreshTimestamp, now)
	}
	if len(first.UtilizationMetrics) != 1 ||
		first.UtilizationMetrics[0].Statistic != "Maximum" ||
		first.UtilizationMetrics[0].Value != 37.5 {
		t.Fatalf("unexpected utilization metrics: %#v", first.UtilizationMetrics)
	}
	if len(first.RecommendationOptions) != 1 {
		t.Fatalf("option count = %d, want 1", len(first.RecommendationOptions))
	}

	option := first.RecommendationOptions[0]
	if option.Rank != 1 || aws.ToString(option.InstanceType) != "t3.medium" {
		t.Fatalf("unexpected recommendation option: %#v", option)
	}
	if option.SavingsOpportunity == nil ||
		option.SavingsOpportunity.Currency != "USD" ||
		option.SavingsOpportunity.EstimatedMonthlySavings != 18.75 ||
		option.SavingsOpportunity.SavingsOpportunityPercent != 25 {
		t.Fatalf("unexpected on-demand savings: %#v", option.SavingsOpportunity)
	}
	if option.SavingsAfterDiscounts == nil ||
		option.SavingsAfterDiscounts.EstimatedMonthlySavings != 12.50 ||
		option.SavingsAfterDiscounts.SavingsOpportunityPercent != 17 {
		t.Fatalf("unexpected post-discount savings: %#v", option.SavingsAfterDiscounts)
	}
	if len(option.ProjectedUtilizationMetrics) != 1 ||
		option.ProjectedUtilizationMetrics[0].Value != 61 {
		t.Fatalf("unexpected projected metrics: %#v", option.ProjectedUtilizationMetrics)
	}

	firstInput := mock.recommendationInputs[0]
	if len(firstInput.AccountIds) != 1 || firstInput.AccountIds[0] != accountID {
		t.Fatalf("first request AccountIds = %#v", firstInput.AccountIds)
	}
	if aws.ToInt32(firstInput.MaxResults) != 25 {
		t.Fatalf("first request MaxResults = %d, want 25", aws.ToInt32(firstInput.MaxResults))
	}
	secondInput := mock.recommendationInputs[1]
	if aws.ToString(secondInput.NextToken) != next {
		t.Fatalf("second request NextToken = %q, want %q",
			aws.ToString(secondInput.NextToken), next)
	}
}

func TestAWSComputeOptimizerAssessEnrollmentStates(t *testing.T) {
	tests := []struct {
		name   string
		status computetypes.Status
		want   CoverageStatus
	}{
		{"inactive", computetypes.StatusInactive, CoverageNotConfigured},
		{"pending", computetypes.StatusPending, CoveragePartial},
		{"failed", computetypes.StatusFailed, CoverageError},
		{"unknown", computetypes.Status("Unexpected"), CoverageUnsupported},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockAWSComputeOptimizer{
				enrollmentOutput: &computeoptimizer.GetEnrollmentStatusOutput{
					Status:       tt.status,
					StatusReason: aws.String("test enrollment reason"),
				},
			}
			collector := &AWSComputeOptimizerCollector{
				Client: mock,
				Region: "us-east-1",
			}

			got, err := collector.Assess(context.Background(), "123456789012")
			if err != nil {
				t.Fatalf("Assess() error = %v", err)
			}
			if got.Status != tt.want {
				t.Fatalf("Status = %q, want %q", got.Status, tt.want)
			}
			if got.EnrollmentReason != "test enrollment reason" {
				t.Fatalf("EnrollmentReason = %q", got.EnrollmentReason)
			}
			if mock.recommendationCalls != 0 {
				t.Fatalf("recommendation calls = %d, want 0", mock.recommendationCalls)
			}
		})
	}
}

func TestAWSComputeOptimizerAssessEnrollmentAPIFailure(t *testing.T) {
	mock := &mockAWSComputeOptimizer{
		enrollmentError: &smithy.GenericAPIError{
			Code:    "AccessDeniedException",
			Message: "not authorized",
		},
	}
	collector := &AWSComputeOptimizerCollector{Client: mock, Region: "us-east-1"}

	got, err := collector.Assess(context.Background(), "123456789012")
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}
	if got.Status != CoveragePermissionDenied {
		t.Fatalf("Status = %q, want %q", got.Status, CoveragePermissionDenied)
	}
	if got.Coverage.Message == "" {
		t.Fatal("expected coverage error message")
	}
	if mock.recommendationCalls != 0 {
		t.Fatalf("recommendation calls = %d, want 0", mock.recommendationCalls)
	}
}

func TestAWSComputeOptimizerAssessPartialPageFailure(t *testing.T) {
	const accountID = "123456789012"
	next := "page-2"

	mock := &mockAWSComputeOptimizer{
		enrollmentOutput: &computeoptimizer.GetEnrollmentStatusOutput{
			Status: computetypes.StatusActive,
		},
		recommendations: []*computeoptimizer.GetEC2InstanceRecommendationsOutput{
			{
				InstanceRecommendations: []computetypes.InstanceRecommendation{
					{
						AccountId:    aws.String(accountID),
						InstanceName: aws.String("collected-before-error"),
					},
				},
				NextToken: &next,
			},
		},
		recommendationErrors: []error{
			nil,
			errors.New("simulated second-page failure"),
		},
	}

	collector := &AWSComputeOptimizerCollector{Client: mock, Region: "us-east-1"}
	got, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() error = %v", err)
	}
	if got.Status != CoveragePartial {
		t.Fatalf("Status = %q, want %q", got.Status, CoveragePartial)
	}
	if len(got.Recommendations) != 1 {
		t.Fatalf("recommendation count = %d, want 1", len(got.Recommendations))
	}
	if got.Coverage.Message == "" {
		t.Fatal("expected partial collection error message")
	}
}

func TestAWSComputeOptimizerAssessPerResourceErrors(t *testing.T) {
	mock := &mockAWSComputeOptimizer{
		enrollmentOutput: &computeoptimizer.GetEnrollmentStatusOutput{
			Status: computetypes.StatusActive,
		},
		recommendations: []*computeoptimizer.GetEC2InstanceRecommendationsOutput{
			{
				Errors: []computetypes.GetRecommendationError{
					{
						Code:       aws.String("Unsupported"),
						Identifier: aws.String("i-unsupported"),
						Message:    aws.String("unsupported instance family"),
					},
				},
			},
		},
	}
	collector := &AWSComputeOptimizerCollector{Client: mock, Region: "us-east-1"}

	got, err := collector.Assess(context.Background(), "123456789012")
	if err != nil {
		t.Fatalf("Assess() error = %v", err)
	}
	if got.Status != CoveragePartial {
		t.Fatalf("Status = %q, want %q", got.Status, CoveragePartial)
	}
	if len(got.Errors) != 1 {
		t.Fatalf("error count = %d, want 1", len(got.Errors))
	}
	if aws.ToString(got.Errors[0].Code) != "Unsupported" ||
		aws.ToString(got.Errors[0].Identifier) != "i-unsupported" ||
		aws.ToString(got.Errors[0].Message) != "unsupported instance family" {
		t.Fatalf("unexpected normalized error: %#v", got.Errors[0])
	}
	if got.Coverage.Message == "" {
		t.Fatal("expected coverage summary for resource errors")
	}
}

func TestAWSComputeOptimizerAssessNoRecommendations(t *testing.T) {
	mock := &mockAWSComputeOptimizer{
		enrollmentOutput: &computeoptimizer.GetEnrollmentStatusOutput{
			Status: computetypes.StatusActive,
		},
		recommendations: []*computeoptimizer.GetEC2InstanceRecommendationsOutput{
			{},
		},
	}
	collector := &AWSComputeOptimizerCollector{Client: mock, Region: "us-east-1"}

	got, err := collector.Assess(context.Background(), "123456789012")
	if err != nil {
		t.Fatalf("Assess() error = %v", err)
	}
	if got.Status != CoverageNoData {
		t.Fatalf("Status = %q, want %q", got.Status, CoverageNoData)
	}
}

func TestAWSComputeOptimizerAssessValidation(t *testing.T) {
	tests := []struct {
		name      string
		collector *AWSComputeOptimizerCollector
		accountID string
	}{
		{
			name:      "nil client",
			collector: &AWSComputeOptimizerCollector{Region: "us-east-1"},
			accountID: "123456789012",
		},
		{
			name: "missing region",
			collector: &AWSComputeOptimizerCollector{
				Client: &mockAWSComputeOptimizer{},
			},
			accountID: "123456789012",
		},
		{
			name: "missing account",
			collector: &AWSComputeOptimizerCollector{
				Client: &mockAWSComputeOptimizer{},
				Region: "us-east-1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.collector.Assess(context.Background(), tt.accountID)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if got == nil || got.Status != CoverageError {
				t.Fatalf("expected error assessment, got %#v", got)
			}
			if got.Coverage.Category != "compute_optimizer_ec2" {
				t.Fatalf("unexpected coverage category: %q", got.Coverage.Category)
			}
		})
	}
}

func TestAWSComputeOptimizerAssessNilCollector(t *testing.T) {
	var collector *AWSComputeOptimizerCollector

	got, err := collector.Assess(context.Background(), "123456789012")
	if err == nil {
		t.Fatal("expected error for nil collector")
	}
	if got == nil || got.Status != CoverageError {
		t.Fatalf("expected error assessment, got %#v", got)
	}
}
