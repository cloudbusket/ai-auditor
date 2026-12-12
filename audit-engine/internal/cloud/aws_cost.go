package cloud

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	costoptimizationhub "github.com/aws/aws-sdk-go-v2/service/costoptimizationhub"
	costtypes "github.com/aws/aws-sdk-go-v2/service/costoptimizationhub/types"
)

// AWSCostOptimizationHubRegion is the API endpoint region used for
// Cost Optimization Hub requests. It is independent of the resource region.
const AWSCostOptimizationHubRegion = "us-east-1"

// AWSCostOptimizationHubAPI defines the read-only Cost Optimization Hub
// operations used by the cost assessment collector.
type AWSCostOptimizationHubAPI interface {
	ListEnrollmentStatuses(
		ctx context.Context,
		params *costoptimizationhub.ListEnrollmentStatusesInput,
		optFns ...func(*costoptimizationhub.Options),
	) (*costoptimizationhub.ListEnrollmentStatusesOutput, error)

	ListRecommendations(
		ctx context.Context,
		params *costoptimizationhub.ListRecommendationsInput,
		optFns ...func(*costoptimizationhub.Options),
	) (*costoptimizationhub.ListRecommendationsOutput, error)
}

// AWSCostCollector retrieves Cost Optimization Hub enrollment and recommendations.
type AWSCostCollector struct {
	Client   AWSCostOptimizationHubAPI
	Region   string
	PageSize int32
}

// AWSCostAssessment is the result of assessing Cost Optimization Hub for one account.
type AWSCostAssessment struct {
	Provider         Provider                `json:"provider"`
	AccountID        string                  `json:"account_id"`
	Region           string                  `json:"region"`
	EnrollmentStatus string                  `json:"enrollment_status,omitempty"`
	Status           CoverageStatus          `json:"status"`
	Recommendations  []AWSCostRecommendation `json:"recommendations"`
	Coverage         Coverage                `json:"coverage"`
}

// AWSCostRecommendation is a normalized Cost Optimization Hub recommendation.
// Pointer fields preserve the distinction between missing values and zero values.
type AWSCostRecommendation struct {
	AccountID                        *string    `json:"account_id,omitempty"`
	RecommendationID                 *string    `json:"recommendation_id,omitempty"`
	ResourceARN                      *string    `json:"resource_arn,omitempty"`
	ResourceID                       *string    `json:"resource_id,omitempty"`
	Region                           *string    `json:"region,omitempty"`
	Source                           string     `json:"source,omitempty"`
	ActionType                       *string    `json:"action_type,omitempty"`
	CurrentResourceType              *string    `json:"current_resource_type,omitempty"`
	CurrentResourceSummary           *string    `json:"current_resource_summary,omitempty"`
	RecommendedResourceType          *string    `json:"recommended_resource_type,omitempty"`
	RecommendedResourceSummary       *string    `json:"recommended_resource_summary,omitempty"`
	EstimatedMonthlyCost             *float64   `json:"estimated_monthly_cost,omitempty"`
	EstimatedMonthlySavings          *float64   `json:"estimated_monthly_savings,omitempty"`
	EstimatedSavingsPercentage       *float64   `json:"estimated_savings_percentage,omitempty"`
	CurrencyCode                     *string    `json:"currency_code,omitempty"`
	ImplementationEffort             *string    `json:"implementation_effort,omitempty"`
	RecommendationLookbackPeriodDays *int32     `json:"recommendation_lookback_period_days,omitempty"`
	LastRefreshTimestamp             *time.Time `json:"last_refresh_timestamp,omitempty"`
	RestartNeeded                    *bool      `json:"restart_needed,omitempty"`
	RollbackPossible                 *bool      `json:"rollback_possible,omitempty"`
}

// NewAWSCostCollector creates a Cost Optimization Hub collector using the
// AWS SDK default credential chain. It does not enable or modify any AWS service.
func NewAWSCostCollector(
	ctx context.Context,
	region string,
) (*AWSCostCollector, error) {
	region = strings.TrimSpace(region)

	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}

	if region != "" {
		cfg.Region = region
	}
	if cfg.Region == "" {
		return nil, fmt.Errorf("AWS region is required; configure AWS_REGION or provide a region")
	}

	return &AWSCostCollector{
		Client:   costoptimizationhub.NewFromConfig(cfg),
		Region:   cfg.Region,
		PageSize: 100,
	}, nil
}

// Assess retrieves account enrollment and, when active, all available
// Cost Optimization Hub recommendations. It performs read-only API calls.
func (c *AWSCostCollector) Assess(
	ctx context.Context,
	accountID string,
) (AWSCostAssessment, error) {
	started := time.Now().UTC()
	accountID = strings.TrimSpace(accountID)

	result := AWSCostAssessment{
		Provider:        ProviderAWS,
		AccountID:       accountID,
		Recommendations: []AWSCostRecommendation{},
	}

	if c == nil || c.Client == nil {
		return result, fmt.Errorf("AWS Cost Optimization Hub client is not configured")
	}

	result.Region = strings.TrimSpace(c.Region)
	if result.Region == "" {
		return result, fmt.Errorf("AWS Cost Optimization Hub region is not configured")
	}
	if accountID == "" {
		return result, fmt.Errorf("AWS account ID is required for cost assessment")
	}

	pageSize := c.PageSize
	if pageSize <= 0 {
		pageSize = 100
	}

	enrollment, err := c.findEnrollment(ctx, accountID, pageSize)
	if err != nil {
		result.Status = classifyAWSError(err)
		result.Coverage = makeAWSCostCoverage(result.Status, 0, err, started)
		return result, fmt.Errorf("list Cost Optimization Hub enrollment statuses: %w", err)
	}

	if enrollment == nil {
		result.Status = CoverageNoData
		result.Coverage = makeAWSCostCoverage(
			result.Status, 0, nil, started,
		)
		result.Coverage.Message = "No enrollment record was returned for this account; enrollment state is unknown."
		return result, nil
	}

	result.EnrollmentStatus = string(enrollment.Status)

	switch enrollment.Status {
	case costtypes.EnrollmentStatusInactive:
		result.Status = CoverageNotConfigured
		result.Coverage = makeAWSCostCoverage(result.Status, 0, nil, started)
		result.Coverage.Message = "Cost Optimization Hub enrollment is inactive for this account."
		return result, nil

	case costtypes.EnrollmentStatusActive:
		// Continue to retrieve recommendations.

	default:
		result.Status = CoverageNoData
		result.Coverage = makeAWSCostCoverage(result.Status, 0, nil, started)
		result.Coverage.Message = "Cost Optimization Hub returned an unrecognized enrollment status."
		return result, nil
	}

	pagesCollected, collectErr := c.collectRecommendations(ctx, accountID, pageSize, &result)
	if collectErr != nil {
		status := CoveragePartial
		if !pagesCollected {
			status = classifyAWSError(collectErr)
		}
		result.Status = status
		result.Coverage = makeAWSCostCoverage(
			status, int64(len(result.Recommendations)), collectErr, started,
		)
		return result, fmt.Errorf("list Cost Optimization Hub recommendations: %w", collectErr)
	}

	result.Status = CoverageCompleted
	if len(result.Recommendations) == 0 {
		result.Status = CoverageNoData
	}
	result.Coverage = makeAWSCostCoverage(
		result.Status, int64(len(result.Recommendations)), nil, started,
	)
	return result, nil
}

func (c *AWSCostCollector) findEnrollment(
	ctx context.Context,
	accountID string,
	pageSize int32,
) (*costtypes.AccountEnrollmentStatus, error) {
	var nextToken *string

	for {
		output, err := c.Client.ListEnrollmentStatuses(
			ctx,
			&costoptimizationhub.ListEnrollmentStatusesInput{
				AccountId:               aws.String(accountID),
				IncludeOrganizationInfo: false,
				MaxResults:              aws.Int32(pageSize),
				NextToken:               nextToken,
			},
		)
		if err != nil {
			return nil, err
		}

		for i := range output.Items {
			item := &output.Items[i]
			if aws.ToString(item.AccountId) == accountID {
				return item, nil
			}
		}

		nextToken = output.NextToken
		if nextToken == nil || strings.TrimSpace(*nextToken) == "" {
			return nil, nil
		}
	}
}

func (c *AWSCostCollector) collectRecommendations(
	ctx context.Context,
	accountID string,
	pageSize int32,
	result *AWSCostAssessment,
) (bool, error) {
	var nextToken *string
	pagesCollected := false

	for {
		output, err := c.Client.ListRecommendations(
			ctx,
			&costoptimizationhub.ListRecommendationsInput{
				Filter: &costtypes.Filter{
					AccountIds: []string{accountID},
				},
				MaxResults: aws.Int32(pageSize),
				NextToken:  nextToken,
			},
		)
		if err != nil {
			return pagesCollected, err
		}
		pagesCollected = true

		for _, recommendation := range output.Items {
			if recommendation.AccountId == nil ||
				aws.ToString(recommendation.AccountId) != accountID {
				continue
			}
			result.Recommendations = append(
				result.Recommendations,
				normalizeAWSCostRecommendation(recommendation),
			)
		}

		nextToken = output.NextToken
		if nextToken == nil || strings.TrimSpace(*nextToken) == "" {
			return pagesCollected, nil
		}
	}
}

func normalizeAWSCostRecommendation(
	recommendation costtypes.Recommendation,
) AWSCostRecommendation {
	return AWSCostRecommendation{
		AccountID:                        recommendation.AccountId,
		RecommendationID:                 recommendation.RecommendationId,
		ResourceARN:                      recommendation.ResourceArn,
		ResourceID:                       recommendation.ResourceId,
		Region:                           recommendation.Region,
		Source:                           string(recommendation.Source),
		ActionType:                       recommendation.ActionType,
		CurrentResourceType:              recommendation.CurrentResourceType,
		CurrentResourceSummary:           recommendation.CurrentResourceSummary,
		RecommendedResourceType:          recommendation.RecommendedResourceType,
		RecommendedResourceSummary:       recommendation.RecommendedResourceSummary,
		EstimatedMonthlyCost:             recommendation.EstimatedMonthlyCost,
		EstimatedMonthlySavings:          recommendation.EstimatedMonthlySavings,
		EstimatedSavingsPercentage:       recommendation.EstimatedSavingsPercentage,
		CurrencyCode:                     recommendation.CurrencyCode,
		ImplementationEffort:             recommendation.ImplementationEffort,
		RecommendationLookbackPeriodDays: recommendation.RecommendationLookbackPeriodInDays,
		LastRefreshTimestamp:             recommendation.LastRefreshTimestamp,
		RestartNeeded:                    recommendation.RestartNeeded,
		RollbackPossible:                 recommendation.RollbackPossible,
	}
}

func makeAWSCostCoverage(
	status CoverageStatus,
	count int64,
	err error,
	started time.Time,
) Coverage {
	completed := time.Now().UTC()
	coverage := Coverage{
		Provider:      ProviderAWS,
		Category:      "cost_optimization_hub",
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
