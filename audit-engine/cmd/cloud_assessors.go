package cmd

import (
	"context"
	"fmt"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/audit"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type cloudAssessmentComponents struct {
	collector                cloud.Collector
	costAssessor             audit.AWSCostAssessor
	computeOptimizerAssessor audit.AWSComputeOptimizerAssessor
	iamAssessor              audit.AWSIAMAssessor
	projectID                string
}

func initializeCloudAssessors(
	ctx context.Context,
	selection cloudProviderSelection,
	awsRegion string,
) (cloudAssessmentComponents, error) {
	components := cloudAssessmentComponents{
		projectID: selection.projectID,
	}

	if !selection.enabled {
		return components, nil
	}

	switch selection.provider {
	case "gcp":
		collector, err := cloud.NewGCPCollector(ctx)
		if err != nil {
			return components, fmt.Errorf("initialize GCP cloud collector: %w", err)
		}
		components.collector = collector

	case "aws":
		collector, err := cloud.NewAWSCollector(ctx, awsRegion)
		if err != nil {
			return components, fmt.Errorf("initialize AWS cloud collector: %w", err)
		}
		components.collector = collector

		costAssessor, err := cloud.NewAWSCostCollector(
			ctx,
			cloud.AWSCostOptimizationHubRegion,
		)
		if err != nil {
			components.costAssessor = awsCostInitErrorAssessor{
				err:    err,
				region: cloud.AWSCostOptimizationHubRegion,
			}
		} else {
			components.costAssessor = costAssessor
		}

		computeOptimizerAssessor, err := cloud.NewAWSComputeOptimizerCollector(
			ctx,
			awsRegion,
		)
		if err != nil {
			components.computeOptimizerAssessor = awsComputeOptimizerInitErrorAssessor{
				err:    err,
				region: awsRegion,
			}
		} else {
			components.computeOptimizerAssessor = computeOptimizerAssessor
		}

		iamAssessor, err := cloud.NewAWSIAMCollector(ctx, awsRegion)
		if err != nil {
			components.iamAssessor = awsIAMInitErrorAssessor{err: err}
		} else {
			components.iamAssessor = iamAssessor
		}

	default:
		return components, fmt.Errorf("unsupported cloud provider %q", selection.provider)
	}

	return components, nil
}
