package cloud

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	costoptimizationhub "github.com/aws/aws-sdk-go-v2/service/costoptimizationhub"
	costtypes "github.com/aws/aws-sdk-go-v2/service/costoptimizationhub/types"
	"github.com/aws/smithy-go"
)

type mockAWSCostHub struct {
	enrollmentOutputs     []*costoptimizationhub.ListEnrollmentStatusesOutput
	enrollmentErrors      []error
	recommendationOutputs []*costoptimizationhub.ListRecommendationsOutput
	recommendationErrors  []error
	enrollmentInputs      []*costoptimizationhub.ListEnrollmentStatusesInput
	recommendationInputs  []*costoptimizationhub.ListRecommendationsInput
	enrollmentCalls       int
	recommendationCalls   int
}

func (m *mockAWSCostHub) ListEnrollmentStatuses(
	_ context.Context,
	input *costoptimizationhub.ListEnrollmentStatusesInput,
	_ ...func(*costoptimizationhub.Options),
) (*costoptimizationhub.ListEnrollmentStatusesOutput, error) {
	m.enrollmentInputs = append(m.enrollmentInputs, input)
	index := m.enrollmentCalls
	m.enrollmentCalls++

	if index < len(m.enrollmentErrors) && m.enrollmentErrors[index] != nil {
		return nil, m.enrollmentErrors[index]
	}
	if index >= len(m.enrollmentOutputs) || m.enrollmentOutputs[index] == nil {
		return nil, errors.New("unexpected enrollment API call")
	}
	return m.enrollmentOutputs[index], nil
}

func (m *mockAWSCostHub) ListRecommendations(
	_ context.Context,
	input *costoptimizationhub.ListRecommendationsInput,
	_ ...func(*costoptimizationhub.Options),
) (*costoptimizationhub.ListRecommendationsOutput, error) {
	m.recommendationInputs = append(m.recommendationInputs, input)
	index := m.recommendationCalls
	m.recommendationCalls++

	if index < len(m.recommendationErrors) && m.recommendationErrors[index] != nil {
		return nil, m.recommendationErrors[index]
	}
	if index >= len(m.recommendationOutputs) || m.recommendationOutputs[index] == nil {
		return nil, errors.New("unexpected recommendations API call")
	}
	return m.recommendationOutputs[index], nil
}

func TestAWSCostCollectorAssessActiveEnrollment(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
		recommendationOutputs: []*costoptimizationhub.ListRecommendationsOutput{
			{
				Items: []costtypes.Recommendation{
					{
						AccountId:               aws.String(accountID),
						RecommendationId:        aws.String("rec-001"),
						EstimatedMonthlySavings: aws.Float64(12.50),
						CurrencyCode:            aws.String("USD"),
					},
				},
			},
		},
	}

	collector := &AWSCostCollector{
		Client:   mock,
		Region:   "us-east-1",
		PageSize: 25,
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}

	if result.Provider != ProviderAWS {
		t.Errorf("Provider = %q, want %q", result.Provider, ProviderAWS)
	}
	if result.AccountID != accountID {
		t.Errorf("AccountID = %q, want %q", result.AccountID, accountID)
	}
	if result.EnrollmentStatus != string(costtypes.EnrollmentStatusActive) {
		t.Errorf("EnrollmentStatus = %q, want Active", result.EnrollmentStatus)
	}
	if result.Status != CoverageCompleted {
		t.Errorf("Status = %q, want %q", result.Status, CoverageCompleted)
	}
	if result.Coverage.Category != "cost_optimization_hub" {
		t.Errorf("Coverage.Category = %q, want cost_optimization_hub", result.Coverage.Category)
	}
	if result.Coverage.ResourceCount != 1 {
		t.Errorf("Coverage.ResourceCount = %d, want 1", result.Coverage.ResourceCount)
	}
	if len(result.Recommendations) != 1 {
		t.Fatalf("recommendation count = %d, want 1", len(result.Recommendations))
	}

	got := result.Recommendations[0]
	if got.RecommendationID == nil || *got.RecommendationID != "rec-001" {
		t.Errorf("RecommendationID = %v, want rec-001", got.RecommendationID)
	}
	if got.EstimatedMonthlySavings == nil || *got.EstimatedMonthlySavings != 12.50 {
		t.Errorf("EstimatedMonthlySavings = %v, want 12.50", got.EstimatedMonthlySavings)
	}
	if got.CurrencyCode == nil || *got.CurrencyCode != "USD" {
		t.Errorf("CurrencyCode = %v, want USD", got.CurrencyCode)
	}

	if mock.enrollmentCalls != 1 {
		t.Errorf("enrollment API calls = %d, want 1", mock.enrollmentCalls)
	}
	if mock.recommendationCalls != 1 {
		t.Errorf("recommendations API calls = %d, want 1", mock.recommendationCalls)
	}
	if got := aws.ToString(mock.enrollmentInputs[0].AccountId); got != accountID {
		t.Errorf("enrollment AccountId = %q, want %q", got, accountID)
	}
	if mock.enrollmentInputs[0].IncludeOrganizationInfo {
		t.Error("IncludeOrganizationInfo = true, want false")
	}
	if got := aws.ToInt32(mock.enrollmentInputs[0].MaxResults); got != 25 {
		t.Errorf("enrollment MaxResults = %d, want 25", got)
	}
}

func TestAWSCostCollectorAssessInactiveEnrollment(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusInactive,
					},
				},
			},
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}

	if result.Status != CoverageNotConfigured {
		t.Errorf("Status = %q, want %q", result.Status, CoverageNotConfigured)
	}
	if result.EnrollmentStatus != string(costtypes.EnrollmentStatusInactive) {
		t.Errorf("EnrollmentStatus = %q, want Inactive", result.EnrollmentStatus)
	}
	if mock.recommendationCalls != 0 {
		t.Errorf("recommendations API calls = %d, want 0", mock.recommendationCalls)
	}
	if result.Coverage.ResourceCount != 0 {
		t.Errorf("Coverage.ResourceCount = %d, want 0", result.Coverage.ResourceCount)
	}
}

func TestAWSCostCollectorAssessNoMatchingEnrollment(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String("111111111111"),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}

	if result.Status != CoverageNoData {
		t.Errorf("Status = %q, want %q", result.Status, CoverageNoData)
	}
	if result.EnrollmentStatus != "" {
		t.Errorf("EnrollmentStatus = %q, want empty", result.EnrollmentStatus)
	}
	if mock.recommendationCalls != 0 {
		t.Errorf("recommendations API calls = %d, want 0", mock.recommendationCalls)
	}
	if result.Coverage.ResourceCount != 0 {
		t.Errorf("Coverage.ResourceCount = %d, want 0", result.Coverage.ResourceCount)
	}
}

func TestAWSCostCollectorAssessPagination(t *testing.T) {
	const accountID = "990871736731"
	const enrollmentToken = "enrollment-page-2"
	const recommendationToken = "recommendation-page-2"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String("111111111111"),
						Status:    costtypes.EnrollmentStatusInactive,
					},
				},
				NextToken: aws.String(enrollmentToken),
			},
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
		recommendationOutputs: []*costoptimizationhub.ListRecommendationsOutput{
			{
				Items: []costtypes.Recommendation{
					{
						AccountId:        aws.String(accountID),
						RecommendationId: aws.String("rec-page-1"),
					},
				},
				NextToken: aws.String(recommendationToken),
			},
			{
				Items: []costtypes.Recommendation{
					{
						AccountId:        aws.String(accountID),
						RecommendationId: aws.String("rec-page-2"),
					},
				},
			},
		},
	}

	collector := &AWSCostCollector{
		Client:   mock,
		Region:   "us-east-1",
		PageSize: 50,
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}

	if result.Status != CoverageCompleted {
		t.Errorf("Status = %q, want %q", result.Status, CoverageCompleted)
	}
	if mock.enrollmentCalls != 2 {
		t.Fatalf("enrollment API calls = %d, want 2", mock.enrollmentCalls)
	}
	if mock.recommendationCalls != 2 {
		t.Fatalf("recommendations API calls = %d, want 2", mock.recommendationCalls)
	}

	if got := aws.ToString(mock.enrollmentInputs[1].NextToken); got != enrollmentToken {
		t.Errorf("second enrollment NextToken = %q, want %q", got, enrollmentToken)
	}
	if got := aws.ToString(mock.recommendationInputs[1].NextToken); got != recommendationToken {
		t.Errorf("second recommendations NextToken = %q, want %q", got, recommendationToken)
	}

	if len(result.Recommendations) != 2 {
		t.Fatalf("recommendation count = %d, want 2", len(result.Recommendations))
	}
	if got := aws.ToString(result.Recommendations[0].RecommendationID); got != "rec-page-1" {
		t.Errorf("first recommendation ID = %q, want rec-page-1", got)
	}
	if got := aws.ToString(result.Recommendations[1].RecommendationID); got != "rec-page-2" {
		t.Errorf("second recommendation ID = %q, want rec-page-2", got)
	}
	if result.Coverage.ResourceCount != 2 {
		t.Errorf("Coverage.ResourceCount = %d, want 2", result.Coverage.ResourceCount)
	}
}

func TestAWSCostCollectorAssessPartialAfterEmptyPage(t *testing.T) {
	const accountID = "990871736731"
	pageError := errors.New("simulated second-page API failure")

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
		recommendationOutputs: []*costoptimizationhub.ListRecommendationsOutput{
			{
				Items:     []costtypes.Recommendation{},
				NextToken: aws.String("recommendation-page-2"),
			},
		},
		recommendationErrors: []error{
			nil,
			pageError,
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err == nil {
		t.Fatal("Assess() error = nil, want second-page API error")
	}
	if !errors.Is(err, pageError) {
		t.Errorf("Assess() error = %v, want wrapped page error", err)
	}
	if result.Status != CoveragePartial {
		t.Errorf("Status = %q, want %q", result.Status, CoveragePartial)
	}
	if result.Coverage.Status != CoveragePartial {
		t.Errorf("Coverage.Status = %q, want %q", result.Coverage.Status, CoveragePartial)
	}
	if result.Coverage.ResourceCount != 0 {
		t.Errorf("Coverage.ResourceCount = %d, want 0", result.Coverage.ResourceCount)
	}
	if mock.recommendationCalls != 2 {
		t.Errorf("recommendations API calls = %d, want 2", mock.recommendationCalls)
	}
}

func TestAWSCostCollectorAssessEnrollmentPermissionDenied(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentErrors: []error{
			&smithy.GenericAPIError{
				Code:    "AccessDeniedException",
				Message: "access denied",
			},
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err == nil {
		t.Fatal("Assess() error = nil, want permission error")
	}
	if result.Status != CoveragePermissionDenied {
		t.Errorf("Status = %q, want %q", result.Status, CoveragePermissionDenied)
	}
	if result.Coverage.Status != CoveragePermissionDenied {
		t.Errorf("Coverage.Status = %q, want %q", result.Coverage.Status, CoveragePermissionDenied)
	}
	if mock.recommendationCalls != 0 {
		t.Errorf("recommendations API calls = %d, want 0", mock.recommendationCalls)
	}
}

func TestAWSCostCollectorAssessRecommendationPermissionDenied(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
		recommendationErrors: []error{
			&smithy.GenericAPIError{
				Code:    "AccessDeniedException",
				Message: "access denied",
			},
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err == nil {
		t.Fatal("Assess() error = nil, want permission error")
	}
	if result.Status != CoveragePermissionDenied {
		t.Errorf("Status = %q, want %q", result.Status, CoveragePermissionDenied)
	}
	if result.Coverage.Status != CoveragePermissionDenied {
		t.Errorf("Coverage.Status = %q, want %q", result.Coverage.Status, CoveragePermissionDenied)
	}
	if mock.recommendationCalls != 1 {
		t.Errorf("recommendations API calls = %d, want 1", mock.recommendationCalls)
	}
}

func TestAWSCostCollectorAssessFiltersAccountAndPreservesZeroValues(t *testing.T) {
	const accountID = "990871736731"

	mock := &mockAWSCostHub{
		enrollmentOutputs: []*costoptimizationhub.ListEnrollmentStatusesOutput{
			{
				Items: []costtypes.AccountEnrollmentStatus{
					{
						AccountId: aws.String(accountID),
						Status:    costtypes.EnrollmentStatusActive,
					},
				},
			},
		},
		recommendationOutputs: []*costoptimizationhub.ListRecommendationsOutput{
			{
				Items: []costtypes.Recommendation{
					{
						AccountId:               aws.String("111111111111"),
						RecommendationId:        aws.String("other-account"),
						EstimatedMonthlySavings: aws.Float64(99.00),
					},
					{
						RecommendationId:        aws.String("missing-account"),
						EstimatedMonthlySavings: aws.Float64(50),
					},
					{
						AccountId:               aws.String(accountID),
						RecommendationId:        aws.String("zero-savings"),
						EstimatedMonthlySavings: aws.Float64(0),
						RestartNeeded:           aws.Bool(false),
					},
				},
			},
		},
	}

	collector := &AWSCostCollector{
		Client: mock,
		Region: "us-east-1",
	}

	result, err := collector.Assess(context.Background(), accountID)
	if err != nil {
		t.Fatalf("Assess() returned unexpected error: %v", err)
	}

	if len(mock.recommendationInputs) != 1 {
		t.Fatalf("recommendation API calls = %d, want 1", len(mock.recommendationInputs))
	}
	filter := mock.recommendationInputs[0].Filter
	if filter == nil {
		t.Fatal("recommendation request Filter is nil")
	}
	if len(filter.AccountIds) != 1 || filter.AccountIds[0] != accountID {
		t.Errorf("Filter.AccountIds = %v, want [%s]", filter.AccountIds, accountID)
	}

	if len(result.Recommendations) != 1 {
		t.Fatalf("recommendation count = %d, want 1", len(result.Recommendations))
	}

	got := result.Recommendations[0]
	if got.RecommendationID == nil || *got.RecommendationID != "zero-savings" {
		t.Errorf("RecommendationID = %v, want zero-savings", got.RecommendationID)
	}
	if got.EstimatedMonthlySavings == nil {
		t.Fatal("EstimatedMonthlySavings is nil, want pointer to zero")
	}
	if *got.EstimatedMonthlySavings != 0 {
		t.Errorf("EstimatedMonthlySavings = %v, want 0", *got.EstimatedMonthlySavings)
	}
	if got.RestartNeeded == nil {
		t.Fatal("RestartNeeded is nil, want pointer to false")
	}
	if *got.RestartNeeded {
		t.Errorf("RestartNeeded = true, want false")
	}
	if got.CurrencyCode != nil {
		t.Errorf("CurrencyCode = %v, want nil", got.CurrencyCode)
	}
	if result.Coverage.ResourceCount != 1 {
		t.Errorf("Coverage.ResourceCount = %d, want 1", result.Coverage.ResourceCount)
	}
}
