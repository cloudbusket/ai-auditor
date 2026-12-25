package cmd

import (
	"context"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/audit"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type awsCostInitErrorAssessor struct {
	err    error
	region string
}

var _ audit.AWSCostAssessor = awsCostInitErrorAssessor{}

func (a awsCostInitErrorAssessor) Assess(
	_ context.Context,
	accountID string,
) (cloud.AWSCostAssessment, error) {
	now := time.Now().UTC()
	return cloud.AWSCostAssessment{
		Provider:        cloud.ProviderAWS,
		AccountID:       accountID,
		Region:          a.region,
		Status:          cloud.CoverageError,
		Recommendations: []cloud.AWSCostRecommendation{},
		Coverage: cloud.Coverage{
			Provider:    cloud.ProviderAWS,
			Category:    "cost_optimization_hub",
			Status:      cloud.CoverageError,
			Message:     a.err.Error(),
			StartedAt:   now,
			CompletedAt: now,
		},
	}, a.err
}

type awsComputeOptimizerInitErrorAssessor struct {
	err    error
	region string
}

var _ audit.AWSComputeOptimizerAssessor = awsComputeOptimizerInitErrorAssessor{}

func (a awsComputeOptimizerInitErrorAssessor) Assess(
	_ context.Context,
	accountID string,
) (*cloud.AWSComputeOptimizerAssessment, error) {
	now := time.Now().UTC()
	return &cloud.AWSComputeOptimizerAssessment{
		Provider:        cloud.ProviderAWS,
		AccountID:       accountID,
		Region:          a.region,
		Status:          cloud.CoverageError,
		Recommendations: []cloud.AWSComputeOptimizerRecommendation{},
		Coverage: cloud.Coverage{
			Provider:    cloud.ProviderAWS,
			Category:    "compute_optimizer_ec2",
			Status:      cloud.CoverageError,
			Message:     a.err.Error(),
			StartedAt:   now,
			CompletedAt: now,
		},
	}, a.err
}
