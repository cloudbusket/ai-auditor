package reporting

import (
	"fmt"
	"strings"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type awsRecommendationComparison struct {
	InstanceID               string
	CurrentType              string
	CostRecommendedType      string
	OptimizerRecommendedType string
	Result                   string
	CostSavings              string
	CostSavingsPercent       string
	CostRefresh              string
	OptimizerSavings         string
	OptimizerSavingsPercent  string
	OptimizerSavingsAfter    string
	OptimizerRefresh         string
}

func compareAWSRecommendations(
	cost *cloud.AWSCostAssessment,
	optimizer *cloud.AWSComputeOptimizerAssessment,
) []awsRecommendationComparison {
	if cost == nil || optimizer == nil {
		return nil
	}

	accountID := strings.TrimSpace(cost.AccountID)
	optimizerRegion := strings.TrimSpace(optimizer.Region)

	if accountID == "" || optimizerRegion == "" ||
		!strings.EqualFold(accountID, strings.TrimSpace(optimizer.AccountID)) {
		return nil
	}

	// Cost.Region is the Cost Optimization Hub API endpoint region.
	// Match recommendations using their EC2 resource region instead.
	costByInstance := make(map[string][]cloud.AWSCostRecommendation)
	for _, recommendation := range cost.Recommendations {
		id, resourceRegion, ok := costRecommendationInstanceID(recommendation, accountID)
		if ok {
			key := strings.ToLower(resourceRegion + "/" + id)
			costByInstance[key] = append(costByInstance[key], recommendation)
		}
	}

	optimizerByInstance := make(map[string][]cloud.AWSComputeOptimizerRecommendation)
	for _, recommendation := range optimizer.Recommendations {
		id, resourceRegion, ok := computeOptimizerInstanceID(recommendation, accountID, optimizerRegion)
		if ok {
			key := strings.ToLower(resourceRegion + "/" + id)
			optimizerByInstance[key] = append(optimizerByInstance[key], recommendation)
		}
	}
	var comparisons []awsRecommendationComparison

	for resourceKey, costRecommendations := range costByInstance {
		optimizerRecommendations := optimizerByInstance[resourceKey]
		keyParts := strings.SplitN(resourceKey, "/", 2)
		if len(keyParts) != 2 {
			continue
		}
		instanceID := keyParts[1]

		// Do not guess when either source returns duplicate recommendations.
		if len(costRecommendations) != 1 || len(optimizerRecommendations) != 1 {
			continue
		}

		costRecommendation := costRecommendations[0]
		optimizerRecommendation := optimizerRecommendations[0]

		var rankOne *cloud.AWSComputeOptimizerOption
		rankOneCount := 0
		for i := range optimizerRecommendation.RecommendationOptions {
			option := &optimizerRecommendation.RecommendationOptions[i]
			if option.Rank == 1 {
				rankOne = option
				rankOneCount++
			}
		}
		if rankOneCount != 1 || rankOne == nil {
			continue
		}

		// Prefer resource summaries (actual EC2 sizes) over generic resource categories.
		costType := firstNonBlank(
			optionalString(costRecommendation.RecommendedResourceSummary),
			optionalString(costRecommendation.RecommendedResourceType),
		)
		optimizerType := optionalString(rankOne.InstanceType)
		currentType := firstNonBlank(
			optionalString(costRecommendation.CurrentResourceSummary),
			optionalString(costRecommendation.CurrentResourceType),
			optionalString(optimizerRecommendation.CurrentInstanceType),
		)

		result := "Comparison incomplete: one or both services did not provide a recommended instance type."
		if costType != "" && optimizerType != "" {
			if strings.EqualFold(costType, optimizerType) {
				result = "Aligned: both services recommend the same instance type. Their savings estimates remain independent."
			} else {
				result = fmt.Sprintf(
					"Source disagreement: Cost Optimization Hub recommends %s, while Compute Optimizer rank 1 recommends %s. Neither result is treated as authoritative by this report.",
					costType,
					optimizerType,
				)
			}
		}

		comparisons = append(comparisons, awsRecommendationComparison{
			InstanceID:               instanceID,
			CurrentType:              displayOrNotProvided(currentType),
			CostRecommendedType:      displayOrNotProvided(costType),
			OptimizerRecommendedType: displayOrNotProvided(optimizerType),
			Result:                   result,
			CostSavings:              formatOptionalMoney(costRecommendation.EstimatedMonthlySavings, costRecommendation.CurrencyCode),
			CostSavingsPercent:       formatOptionalPercent(costRecommendation.EstimatedSavingsPercentage),
			CostRefresh:              formatOptionalTime(costRecommendation.LastRefreshTimestamp),
			OptimizerSavings:         formatOptimizerSavings(rankOne.SavingsOpportunity),
			OptimizerSavingsPercent:  formatOptimizerPercent(rankOne.SavingsOpportunity),
			OptimizerSavingsAfter:    formatOptimizerSavings(rankOne.SavingsAfterDiscounts),
			OptimizerRefresh:         formatOptionalTime(optimizerRecommendation.LastRefreshTimestamp),
		})
	}

	return comparisons
}

func costRecommendationInstanceID(
	recommendation cloud.AWSCostRecommendation,
	accountID string,
) (id, resourceRegion string, ok bool) {
	id = optionalString(recommendation.ResourceID)
	resourceRegion = optionalString(recommendation.Region)

	if recommendation.ResourceARN != nil && strings.TrimSpace(*recommendation.ResourceARN) != "" {
		arnID, arnAccount, arnRegion, valid := parseEC2InstanceARN(*recommendation.ResourceARN)
		if !valid || !strings.EqualFold(arnAccount, accountID) {
			return "", "", false
		}
		if id != "" && !strings.EqualFold(id, arnID) {
			return "", "", false
		}
		if resourceRegion != "" && !strings.EqualFold(resourceRegion, arnRegion) {
			return "", "", false
		}
		id = arnID
		resourceRegion = arnRegion
	}

	if recommendation.AccountID != nil &&
		!strings.EqualFold(strings.TrimSpace(*recommendation.AccountID), accountID) {
		return "", "", false
	}

	return id, resourceRegion, validEC2InstanceID(id) && resourceRegion != ""
}

func computeOptimizerInstanceID(
	recommendation cloud.AWSComputeOptimizerRecommendation,
	accountID, assessmentRegion string,
) (id, resourceRegion string, ok bool) {
	if recommendation.InstanceARN == nil {
		return "", "", false
	}

	id, arnAccount, arnRegion, valid := parseEC2InstanceARN(*recommendation.InstanceARN)
	if !valid ||
		!strings.EqualFold(arnAccount, accountID) ||
		!strings.EqualFold(arnRegion, assessmentRegion) {
		return "", "", false
	}

	if recommendation.AccountID != nil &&
		!strings.EqualFold(strings.TrimSpace(*recommendation.AccountID), accountID) {
		return "", "", false
	}

	return id, arnRegion, true
}

func parseEC2InstanceARN(value string) (id, accountID, region string, ok bool) {
	parts := strings.Split(strings.TrimSpace(value), ":")
	if len(parts) != 6 || parts[0] != "arn" || parts[1] != "aws" || parts[2] != "ec2" {
		return "", "", "", false
	}

	resource := strings.Split(parts[5], "/")
	if len(resource) != 2 || resource[0] != "instance" || !validEC2InstanceID(resource[1]) {
		return "", "", "", false
	}

	if parts[3] == "" || parts[4] == "" {
		return "", "", "", false
	}

	return resource[1], parts[4], parts[3], true
}

func validEC2InstanceID(value string) bool {
	if !strings.HasPrefix(value, "i-") {
		return false
	}
	hex := strings.TrimPrefix(value, "i-")
	if len(hex) < 8 || len(hex) > 17 {
		return false
	}
	for _, character := range hex {
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f') ||
			(character >= 'A' && character <= 'F')) {
			return false
		}
	}
	return true
}

func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func displayOrNotProvided(value string) string {
	if value == "" {
		return "Not provided"
	}
	return value
}

func firstNonBlank(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return "Not provided"
}

func formatOptionalMoney(amount *float64, currency *string) string {
	if amount == nil {
		return "Not provided"
	}
	code := optionalString(currency)
	if code == "" {
		return fmt.Sprintf("%.2f (currency not provided)", *amount)
	}
	return fmt.Sprintf("%.2f %s", *amount, code)
}

func formatOptionalPercent(value *float64) string {
	if value == nil {
		return "Not provided"
	}
	return fmt.Sprintf("%.2f%%", *value)
}

func formatOptionalTime(value *time.Time) string {
	if value == nil {
		return "Not provided"
	}
	return value.UTC().Format("02 Jan 2006 15:04:05 UTC")
}

func formatOptimizerSavings(value *cloud.AWSComputeOptimizerSavings) string {
	if value == nil {
		return "Not provided"
	}
	if strings.TrimSpace(value.Currency) == "" {
		return fmt.Sprintf("%.2f (currency not provided)", value.EstimatedMonthlySavings)
	}
	return fmt.Sprintf("%.2f %s", value.EstimatedMonthlySavings, value.Currency)
}

func formatOptimizerPercent(value *cloud.AWSComputeOptimizerSavings) string {
	if value == nil {
		return "Not provided"
	}
	return fmt.Sprintf("%.2f%%", value.SavingsOpportunityPercent)
}
