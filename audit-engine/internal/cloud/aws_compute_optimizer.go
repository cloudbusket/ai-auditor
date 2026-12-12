package cloud

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	computeoptimizer "github.com/aws/aws-sdk-go-v2/service/computeoptimizer"
	computetypes "github.com/aws/aws-sdk-go-v2/service/computeoptimizer/types"
)

// AWSComputeOptimizerAPI defines the read-only Compute Optimizer operations
// required by the EC2 recommendation collector.
type AWSComputeOptimizerAPI interface {
	GetEnrollmentStatus(
		ctx context.Context,
		params *computeoptimizer.GetEnrollmentStatusInput,
		optFns ...func(*computeoptimizer.Options),
	) (*computeoptimizer.GetEnrollmentStatusOutput, error)

	GetEC2InstanceRecommendations(
		ctx context.Context,
		params *computeoptimizer.GetEC2InstanceRecommendationsInput,
		optFns ...func(*computeoptimizer.Options),
	) (*computeoptimizer.GetEC2InstanceRecommendationsOutput, error)
}

// AWSComputeOptimizerCollector retrieves EC2 recommendations for one AWS account.
type AWSComputeOptimizerCollector struct {
	Client   AWSComputeOptimizerAPI
	Region   string
	PageSize int32
}

// AWSComputeOptimizerAssessment is the normalized result of an EC2
// Compute Optimizer assessment.
type AWSComputeOptimizerAssessment struct {
	Provider         Provider                            `json:"provider"`
	AccountID        string                              `json:"account_id"`
	Region           string                              `json:"region"`
	EnrollmentStatus string                              `json:"enrollment_status,omitempty"`
	EnrollmentReason string                              `json:"enrollment_reason,omitempty"`
	Status           CoverageStatus                      `json:"status"`
	Recommendations  []AWSComputeOptimizerRecommendation `json:"recommendations"`
	Errors           []AWSComputeOptimizerError          `json:"errors,omitempty"`
	Coverage         Coverage                            `json:"coverage"`
}

// AWSComputeOptimizerRecommendation is a normalized EC2 recommendation.
type AWSComputeOptimizerRecommendation struct {
	AccountID              *string                     `json:"account_id,omitempty"`
	InstanceARN            *string                     `json:"instance_arn,omitempty"`
	InstanceName           *string                     `json:"instance_name,omitempty"`
	CurrentInstanceType    *string                     `json:"current_instance_type,omitempty"`
	Finding                string                      `json:"finding,omitempty"`
	FindingReasonCodes     []string                    `json:"finding_reason_codes,omitempty"`
	CurrentPerformanceRisk string                      `json:"current_performance_risk,omitempty"`
	InstanceState          string                      `json:"instance_state,omitempty"`
	LookBackPeriodInDays   float64                     `json:"look_back_period_in_days,omitempty"`
	LastRefreshTimestamp   *time.Time                  `json:"last_refresh_timestamp,omitempty"`
	InferredWorkloadTypes  []string                    `json:"inferred_workload_types,omitempty"`
	RecommendationOptions  []AWSComputeOptimizerOption `json:"recommendation_options,omitempty"`
	UtilizationMetrics     []AWSComputeOptimizerMetric `json:"utilization_metrics,omitempty"`
}

// AWSComputeOptimizerOption is one ranked EC2 recommendation option.
type AWSComputeOptimizerOption struct {
	Rank                        int32                       `json:"rank"`
	InstanceType                *string                     `json:"instance_type,omitempty"`
	MigrationEffort             string                      `json:"migration_effort,omitempty"`
	PerformanceRisk             float64                     `json:"performance_risk"`
	SavingsOpportunity          *AWSComputeOptimizerSavings `json:"savings_opportunity,omitempty"`
	SavingsAfterDiscounts       *AWSComputeOptimizerSavings `json:"savings_after_discounts,omitempty"`
	ProjectedUtilizationMetrics []AWSComputeOptimizerMetric `json:"projected_utilization_metrics,omitempty"`
}

// AWSComputeOptimizerSavings retains the currency and estimated monthly amount.
// The percentage is optional because AWS may not return savings information.
type AWSComputeOptimizerSavings struct {
	Currency                  string  `json:"currency,omitempty"`
	EstimatedMonthlySavings   float64 `json:"estimated_monthly_savings"`
	SavingsOpportunityPercent float64 `json:"savings_opportunity_percentage"`
}

// AWSComputeOptimizerMetric represents a utilization metric returned by AWS.
// Compute Optimizer reports the Maximum statistic for these metrics.
type AWSComputeOptimizerMetric struct {
	Name      string  `json:"name"`
	Statistic string  `json:"statistic"`
	Value     float64 `json:"value"`
}

// AWSComputeOptimizerError preserves a per-resource error returned by AWS.
type AWSComputeOptimizerError struct {
	Code       *string `json:"code,omitempty"`
	Identifier *string `json:"identifier,omitempty"`
	Message    *string `json:"message,omitempty"`
}

// NewAWSComputeOptimizerCollector creates a collector using the AWS default
// credential chain. The region is the Compute Optimizer API endpoint region.
func NewAWSComputeOptimizerCollector(
	ctx context.Context,
	region string,
) (*AWSComputeOptimizerCollector, error) {
	region = strings.TrimSpace(region)
	if region == "" {
		return nil, fmt.Errorf("AWS Compute Optimizer region is required")
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration for Compute Optimizer: %w", err)
	}

	return &AWSComputeOptimizerCollector{
		Client:   computeoptimizer.NewFromConfig(cfg),
		Region:   region,
		PageSize: 100,
	}, nil
}

// Assess retrieves enrollment status and, when active, all EC2 recommendations.
// AWS API failures are represented in the assessment and coverage result.
func (c *AWSComputeOptimizerCollector) Assess(
	ctx context.Context,
	accountID string,
) (*AWSComputeOptimizerAssessment, error) {
	started := time.Now().UTC()

	if c == nil {
		err := fmt.Errorf("AWS Compute Optimizer collector is nil")
		result := &AWSComputeOptimizerAssessment{
			Provider:  ProviderAWS,
			AccountID: strings.TrimSpace(accountID),
			Status:    CoverageError,
		}
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, err, started,
		)
		return result, err
	}

	result := &AWSComputeOptimizerAssessment{
		Provider:        ProviderAWS,
		AccountID:       strings.TrimSpace(accountID),
		Region:          strings.TrimSpace(c.Region),
		Status:          CoverageError,
		Recommendations: []AWSComputeOptimizerRecommendation{},
	}

	if c.Client == nil {
		err := fmt.Errorf("AWS Compute Optimizer client is nil")
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, err, started,
		)
		return result, err
	}
	if result.Region == "" {
		err := fmt.Errorf("AWS Compute Optimizer region is required")
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, err, started,
		)
		return result, err
	}
	if result.AccountID == "" {
		err := fmt.Errorf("AWS account ID is required")
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, err, started,
		)
		return result, err
	}

	enrollment, err := c.Client.GetEnrollmentStatus(
		ctx,
		&computeoptimizer.GetEnrollmentStatusInput{},
	)
	if err != nil {
		result.Status = classifyAWSError(err)
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, err, started,
		)
		return result, nil
	}

	result.EnrollmentStatus = string(enrollment.Status)
	result.EnrollmentReason = aws.ToString(enrollment.StatusReason)

	switch enrollment.Status {
	case computetypes.StatusActive:
		// Continue with recommendation collection.
	case computetypes.StatusInactive:
		result.Status = CoverageNotConfigured
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, nil, started,
		)
		return result, nil
	case computetypes.StatusPending:
		result.Status = CoveragePartial
		message := fmt.Errorf(
			"Compute Optimizer enrollment is pending: %s",
			result.EnrollmentReason,
		)
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, message, started,
		)
		return result, nil
	case computetypes.StatusFailed:
		result.Status = CoverageError
		message := fmt.Errorf(
			"Compute Optimizer enrollment failed: %s",
			result.EnrollmentReason,
		)
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, message, started,
		)
		return result, nil
	default:
		result.Status = CoverageUnsupported
		message := fmt.Errorf(
			"unrecognized Compute Optimizer enrollment status %q",
			result.EnrollmentStatus,
		)
		result.Coverage = makeAWSComputeOptimizerCoverage(
			result.Status, 0, message, started,
		)
		return result, nil
	}

	pageSize := c.PageSize
	if pageSize <= 0 {
		pageSize = 100
	}

	pagesCollected, collectErr := c.collectEC2Recommendations(
		ctx, result.AccountID, pageSize, result,
	)

	switch {
	case collectErr != nil && pagesCollected:
		result.Status = CoveragePartial
	case collectErr != nil:
		result.Status = classifyAWSError(collectErr)
	case len(result.Errors) > 0:
		result.Status = CoveragePartial
	case len(result.Recommendations) == 0:
		result.Status = CoverageNoData
	default:
		result.Status = CoverageCompleted
	}

	result.Coverage = makeAWSComputeOptimizerCoverage(
		result.Status,
		int64(len(result.Recommendations)),
		collectErr,
		started,
	)

	if collectErr != nil && result.Coverage.Message == "" {
		result.Coverage.Message = collectErr.Error()
	}
	if len(result.Errors) > 0 {
		summary := fmt.Sprintf(
			"%d EC2 recommendation resource error(s) returned by AWS",
			len(result.Errors),
		)
		if result.Coverage.Message != "" {
			result.Coverage.Message += "; " + summary
		} else {
			result.Coverage.Message = summary
		}
	}

	return result, nil
}

func (c *AWSComputeOptimizerCollector) collectEC2Recommendations(
	ctx context.Context,
	accountID string,
	pageSize int32,
	result *AWSComputeOptimizerAssessment,
) (bool, error) {
	var nextToken *string
	pagesCollected := false

	for {
		output, err := c.Client.GetEC2InstanceRecommendations(
			ctx,
			&computeoptimizer.GetEC2InstanceRecommendationsInput{
				AccountIds: []string{accountID},
				MaxResults: aws.Int32(pageSize),
				NextToken:  nextToken,
			},
		)
		if err != nil {
			return pagesCollected, err
		}
		pagesCollected = true

		for _, recommendation := range output.InstanceRecommendations {
			if recommendation.AccountId == nil ||
				aws.ToString(recommendation.AccountId) != accountID {
				continue
			}
			result.Recommendations = append(
				result.Recommendations,
				normalizeAWSComputeOptimizerRecommendation(recommendation),
			)
		}

		for _, item := range output.Errors {
			result.Errors = append(result.Errors, AWSComputeOptimizerError{
				Code:       item.Code,
				Identifier: item.Identifier,
				Message:    item.Message,
			})
		}

		nextToken = output.NextToken
		if nextToken == nil || strings.TrimSpace(*nextToken) == "" {
			return pagesCollected, nil
		}
	}
}

func normalizeAWSComputeOptimizerRecommendation(
	recommendation computetypes.InstanceRecommendation,
) AWSComputeOptimizerRecommendation {
	result := AWSComputeOptimizerRecommendation{
		AccountID:              recommendation.AccountId,
		InstanceARN:            recommendation.InstanceArn,
		InstanceName:           recommendation.InstanceName,
		CurrentInstanceType:    recommendation.CurrentInstanceType,
		Finding:                string(recommendation.Finding),
		CurrentPerformanceRisk: string(recommendation.CurrentPerformanceRisk),
		InstanceState:          string(recommendation.InstanceState),
		LookBackPeriodInDays:   recommendation.LookBackPeriodInDays,
		LastRefreshTimestamp:   recommendation.LastRefreshTimestamp,
	}

	for _, code := range recommendation.FindingReasonCodes {
		result.FindingReasonCodes = append(
			result.FindingReasonCodes, string(code),
		)
	}
	for _, workload := range recommendation.InferredWorkloadTypes {
		result.InferredWorkloadTypes = append(
			result.InferredWorkloadTypes, string(workload),
		)
	}
	for _, metric := range recommendation.UtilizationMetrics {
		result.UtilizationMetrics = append(
			result.UtilizationMetrics,
			normalizeAWSComputeOptimizerMetric(metric),
		)
	}
	for _, option := range recommendation.RecommendationOptions {
		result.RecommendationOptions = append(
			result.RecommendationOptions,
			normalizeAWSComputeOptimizerOption(option),
		)
	}

	return result
}

func normalizeAWSComputeOptimizerOption(
	option computetypes.InstanceRecommendationOption,
) AWSComputeOptimizerOption {
	result := AWSComputeOptimizerOption{
		Rank:            option.Rank,
		InstanceType:    option.InstanceType,
		MigrationEffort: string(option.MigrationEffort),
		PerformanceRisk: option.PerformanceRisk,
	}

	if option.SavingsOpportunity != nil {
		result.SavingsOpportunity = &AWSComputeOptimizerSavings{
			SavingsOpportunityPercent: option.SavingsOpportunity.SavingsOpportunityPercentage,
		}
		if monthly := option.SavingsOpportunity.EstimatedMonthlySavings; monthly != nil {
			result.SavingsOpportunity.Currency = string(monthly.Currency)
			result.SavingsOpportunity.EstimatedMonthlySavings = monthly.Value
		}
	}

	if option.SavingsOpportunityAfterDiscounts != nil {
		result.SavingsAfterDiscounts = &AWSComputeOptimizerSavings{
			SavingsOpportunityPercent: option.SavingsOpportunityAfterDiscounts.SavingsOpportunityPercentage,
		}
		if monthly := option.SavingsOpportunityAfterDiscounts.EstimatedMonthlySavings; monthly != nil {
			result.SavingsAfterDiscounts.Currency = string(monthly.Currency)
			result.SavingsAfterDiscounts.EstimatedMonthlySavings = monthly.Value
		}
	}

	for _, metric := range option.ProjectedUtilizationMetrics {
		result.ProjectedUtilizationMetrics = append(
			result.ProjectedUtilizationMetrics,
			normalizeAWSComputeOptimizerMetric(metric),
		)
	}

	return result
}

func normalizeAWSComputeOptimizerMetric(
	metric computetypes.UtilizationMetric,
) AWSComputeOptimizerMetric {
	return AWSComputeOptimizerMetric{
		Name:      string(metric.Name),
		Statistic: string(metric.Statistic),
		Value:     metric.Value,
	}
}

func makeAWSComputeOptimizerCoverage(
	status CoverageStatus,
	count int64,
	err error,
	started time.Time,
) Coverage {
	completed := time.Now().UTC()
	coverage := Coverage{
		Provider:      ProviderAWS,
		Category:      "compute_optimizer_ec2",
		Status:        status,
		ResourceCount: count,
		StartedAt:     started,
		CompletedAt:   completed,
		DurationMs:    completed.Sub(started).Milliseconds(),
	}
	if err != nil {
		coverage.Message = err.Error()
	}
	return coverage
}
