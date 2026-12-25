package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func TestAWSCostInitErrorAssessor(t *testing.T) {
	initErr := errors.New("cost assessor initialization failed")
	assessor := awsCostInitErrorAssessor{
		err:    initErr,
		region: cloud.AWSCostOptimizationHubRegion,
	}

	assessment, err := assessor.Assess(context.Background(), "123456789012")
	if !errors.Is(err, initErr) {
		t.Fatalf("Assess() error = %v; want %v", err, initErr)
	}
	if assessment.Provider != cloud.ProviderAWS ||
		assessment.AccountID != "123456789012" ||
		assessment.Region != cloud.AWSCostOptimizationHubRegion {
		t.Errorf("unexpected assessment identity: %#v", assessment)
	}
	if assessment.Status != cloud.CoverageError ||
		assessment.Coverage.Status != cloud.CoverageError ||
		assessment.Coverage.Category != "cost_optimization_hub" {
		t.Errorf("unexpected assessment coverage: %#v", assessment.Coverage)
	}
	if assessment.Coverage.Message != initErr.Error() {
		t.Errorf("coverage message = %q; want %q", assessment.Coverage.Message, initErr)
	}
	if assessment.Coverage.StartedAt.IsZero() ||
		assessment.Coverage.CompletedAt.IsZero() {
		t.Errorf("coverage timestamps must be populated: %#v", assessment.Coverage)
	}
	if assessment.Recommendations == nil {
		t.Error("Recommendations is nil; want an empty slice")
	}
}

func TestAWSComputeOptimizerInitErrorAssessor(t *testing.T) {
	initErr := errors.New("compute optimizer initialization failed")
	assessor := awsComputeOptimizerInitErrorAssessor{
		err:    initErr,
		region: "eu-north-1",
	}

	assessment, err := assessor.Assess(context.Background(), "123456789012")
	if !errors.Is(err, initErr) {
		t.Fatalf("Assess() error = %v; want %v", err, initErr)
	}
	if assessment == nil {
		t.Fatal("Assess() returned a nil assessment")
	}
	if assessment.Provider != cloud.ProviderAWS ||
		assessment.AccountID != "123456789012" ||
		assessment.Region != "eu-north-1" {
		t.Errorf("unexpected assessment identity: %#v", assessment)
	}
	if assessment.Status != cloud.CoverageError ||
		assessment.Coverage.Status != cloud.CoverageError ||
		assessment.Coverage.Category != "compute_optimizer_ec2" {
		t.Errorf("unexpected assessment coverage: %#v", assessment.Coverage)
	}
	if assessment.Coverage.Message != initErr.Error() {
		t.Errorf("coverage message = %q; want %q", assessment.Coverage.Message, initErr)
	}
	if assessment.Coverage.StartedAt.IsZero() ||
		assessment.Coverage.CompletedAt.IsZero() {
		t.Errorf("coverage timestamps must be populated: %#v", assessment.Coverage)
	}
	if assessment.Recommendations == nil {
		t.Error("Recommendations is nil; want an empty slice")
	}
}
