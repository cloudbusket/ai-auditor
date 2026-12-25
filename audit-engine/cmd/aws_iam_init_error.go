package cmd

import (
	"context"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/audit"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type awsIAMInitErrorAssessor struct {
	err error
}

var _ audit.AWSIAMAssessor = awsIAMInitErrorAssessor{}

func (a awsIAMInitErrorAssessor) Assess(
	_ context.Context,
	_ string,
) (*cloud.AWSIAMAssessment, error) {
	return nil, a.err
}
