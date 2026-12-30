package audit

import (
	"context"
	"fmt"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/appsec"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/graph"
)

// AWSCostAssessor retrieves AWS Cost Optimization Hub recommendations.
type AWSCostAssessor interface {
	Assess(ctx context.Context, accountID string) (cloud.AWSCostAssessment, error)
}

// AWSComputeOptimizerAssessor retrieves AWS Compute Optimizer recommendations.
type AWSComputeOptimizerAssessor interface {
	Assess(ctx context.Context, accountID string) (*cloud.AWSComputeOptimizerAssessment, error)
}

// AWSIAMAssessor retrieves AWS account identity and authorization evidence.
type AWSIAMAssessor interface {
	Assess(ctx context.Context, accountID string) (*cloud.AWSIAMAssessment, error)
}

// Config defines the settings for a consolidated audit.
type Config struct {
	TargetPath                  string
	Timeout                     time.Duration
	CloudCollector              cloud.Collector
	CloudConfig                 cloud.Config
	AWSCostAssessor             AWSCostAssessor
	AWSComputeOptimizerAssessor AWSComputeOptimizerAssessor
	AWSIAMAssessor              AWSIAMAssessor
	CloudOnly                   bool
}

// Run executes infrastructure, optional application security,
// and optional cloud discovery checks.
// It does not install or authenticate external scanners.
func Run(
	ctx context.Context,
	scanner appsec.Scanner,
	config Config,
) checks.Report {
	report := checks.NewReport()

	if !config.CloudOnly {
		// Infrastructure assessment: host, Docker and Kubernetes.
		infrastructureStarted := time.Now().UTC()
		infrastructureReport := checks.RunHostChecks()
		infrastructureCompleted := time.Now().UTC()

		infrastructureStatus := checks.ModuleCompleted
		infrastructureMessage := "Host, Docker and Kubernetes checks were executed."

		for _, finding := range infrastructureReport.Findings {
			report.Add(finding)

			if finding.Status == checks.StatusError {
				infrastructureStatus = checks.ModuleFailed
				infrastructureMessage = "Infrastructure assessment encountered an error."
			}
		}

		report.AddModule(checks.ModuleResult{
			Name:        "infrastructure",
			Status:      infrastructureStatus,
			Message:     infrastructureMessage,
			StartedAt:   infrastructureStarted,
			CompletedAt: infrastructureCompleted,
			DurationMs:  infrastructureCompleted.Sub(infrastructureStarted).Milliseconds(),
		})

		// Optional application security assessment.
		appsecReport := checks.RunAppSecChecks(
			ctx,
			scanner,
			appsec.ScannerConfig{
				TargetPath: config.TargetPath,
				Timeout:    config.Timeout,
			},
		)

		// The AppSec check owns its module status and timing.
		for _, module := range appsecReport.Modules {
			report.AddModule(module)
		}

		for _, finding := range appsecReport.Findings {
			report.Add(finding)
		}
	}

	// Optional cloud discovery. It runs only when a project ID
	// or a cloud collector has been explicitly configured.
	if config.CloudConfig.ProjectID != "" || config.CloudCollector != nil {
		runCloudDiscovery(ctx, &report, config)
	}

	if report.CloudInventory != nil &&
		report.CloudInventory.Provider == cloud.ProviderAWS &&
		config.AWSCostAssessor != nil {
		runAWSCostAssessment(ctx, &report, config)
	}

	if report.CloudInventory != nil &&
		report.CloudInventory.Provider == cloud.ProviderAWS &&
		config.AWSComputeOptimizerAssessor != nil {
		runAWSComputeOptimizerAssessment(ctx, &report, config)
	}
	if report.CloudInventory != nil &&
		report.CloudInventory.Provider == cloud.ProviderAWS &&
		config.AWSIAMAssessor != nil {
		runAWSIAMAssessment(ctx, &report, config)
	}

	return report
}

func runAWSCostAssessment(
	ctx context.Context,
	report *checks.Report,
	config Config,
) {
	started := time.Now().UTC()
	accountID := report.CloudInventory.AccountID

	if accountID == "" {
		completed := time.Now().UTC()
		coverage := checks.Coverage{
			Provider:    string(cloud.ProviderAWS),
			Category:    "cost_optimization_hub",
			Status:      checks.CoverageError,
			Message:     "AWS account ID is unavailable; cost assessment was not run.",
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		}
		report.AddCoverage(coverage)
		report.AddModule(checks.ModuleResult{
			Name:        "aws_cost_optimization",
			Status:      checks.ModuleFailed,
			Message:     coverage.Message,
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		})
		return
	}

	assessment, err := config.AWSCostAssessor.Assess(ctx, accountID)
	completed := time.Now().UTC()

	// Preserve partial assessment data even when the API returned an error.
	// Assign the assessment after normalizing its coverage below.
	//report.AWSCostAssessment = &assessment

	coverage := checks.Coverage{
		Provider:      string(assessment.Coverage.Provider),
		Category:      assessment.Coverage.Category,
		Status:        checks.CoverageStatus(assessment.Coverage.Status),
		ResourceCount: assessment.Coverage.ResourceCount,
		Message:       assessment.Coverage.Message,
		StartedAt:     assessment.Coverage.StartedAt,
		CompletedAt:   assessment.Coverage.CompletedAt,
		DurationMs:    assessment.Coverage.DurationMs,
	}
	if coverage.Provider == "" {
		coverage.Provider = string(cloud.ProviderAWS)
	}
	if coverage.Category == "" {
		coverage.Category = "cost_optimization_hub"
	}
	if coverage.Status == "" {
		coverage.Status = checks.CoverageError
	}
	if coverage.StartedAt.IsZero() {
		coverage.StartedAt = started
	}
	if coverage.CompletedAt.IsZero() {
		coverage.CompletedAt = completed
	}
	if coverage.DurationMs == 0 {
		coverage.DurationMs = completed.Sub(started).Milliseconds()
	}
	if err != nil && coverage.Message == "" {
		coverage.Message = err.Error()
	}
	assessment.Coverage = cloud.Coverage{
		Provider:      cloud.Provider(coverage.Provider),
		Category:      coverage.Category,
		Status:        cloud.CoverageStatus(coverage.Status),
		ResourceCount: coverage.ResourceCount,
		Message:       coverage.Message,
		StartedAt:     coverage.StartedAt,
		CompletedAt:   coverage.CompletedAt,
		DurationMs:    coverage.DurationMs,
	}
	report.AWSCostAssessment = &assessment
	report.AddCoverage(coverage)

	moduleStatus := checks.ModuleCompleted
	moduleMessage := "AWS Cost Optimization Hub assessment completed."
	if coverage.Status == checks.CoveragePartial {
		moduleMessage = "AWS cost assessment completed with partial recommendation data."
	} else if err != nil || coverage.Status == checks.CoverageError ||
		coverage.Status == checks.CoveragePermissionDenied {
		moduleStatus = checks.ModuleFailed
		moduleMessage = "AWS cost assessment could not be completed: " + coverage.Message
	} else if coverage.Status != checks.CoverageCompleted {
		moduleMessage = "AWS cost assessment completed with coverage status: " + string(coverage.Status) + "."
	}

	report.AddModule(checks.ModuleResult{
		Name:        "aws_cost_optimization",
		Status:      moduleStatus,
		Message:     moduleMessage,
		StartedAt:   started,
		CompletedAt: completed,
		DurationMs:  completed.Sub(started).Milliseconds(),
	})
}

func runAWSComputeOptimizerAssessment(
	ctx context.Context,
	report *checks.Report,
	config Config,
) {
	started := time.Now().UTC()
	accountID := report.CloudInventory.AccountID

	if accountID == "" {
		completed := time.Now().UTC()
		coverage := checks.Coverage{
			Provider:    string(cloud.ProviderAWS),
			Category:    "compute_optimizer_ec2",
			Status:      checks.CoverageError,
			Message:     "AWS account ID is unavailable; Compute Optimizer assessment was not run.",
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		}
		report.AddCoverage(coverage)
		report.AddModule(checks.ModuleResult{
			Name:        "aws_compute_optimizer",
			Status:      checks.ModuleFailed,
			Message:     coverage.Message,
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		})
		return
	}

	assessment, err := config.AWSComputeOptimizerAssessor.Assess(ctx, accountID)
	completed := time.Now().UTC()

	if assessment == nil {
		if err == nil {
			err = fmt.Errorf("AWS Compute Optimizer assessor returned a nil assessment")
		}
		assessment = &cloud.AWSComputeOptimizerAssessment{
			Provider:  cloud.ProviderAWS,
			AccountID: accountID,
			Status:    cloud.CoverageError,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "compute_optimizer_ec2",
				Status:   cloud.CoverageError,
				Message:  err.Error(),
			},
		}
	}

	coverage := checks.Coverage{
		Provider:      string(assessment.Coverage.Provider),
		Category:      assessment.Coverage.Category,
		Status:        checks.CoverageStatus(assessment.Coverage.Status),
		ResourceCount: assessment.Coverage.ResourceCount,
		Message:       assessment.Coverage.Message,
		StartedAt:     assessment.Coverage.StartedAt,
		CompletedAt:   assessment.Coverage.CompletedAt,
		DurationMs:    assessment.Coverage.DurationMs,
	}
	if coverage.Provider == "" {
		coverage.Provider = string(cloud.ProviderAWS)
	}
	if coverage.Category == "" {
		coverage.Category = "compute_optimizer_ec2"
	}
	if coverage.Status == "" {
		coverage.Status = checks.CoverageError
	}
	if coverage.StartedAt.IsZero() {
		coverage.StartedAt = started
	}
	if coverage.CompletedAt.IsZero() {
		coverage.CompletedAt = completed
	}
	if coverage.DurationMs == 0 {
		coverage.DurationMs = completed.Sub(started).Milliseconds()
	}
	if err != nil && coverage.Message == "" {
		coverage.Message = err.Error()
	}

	assessment.Coverage = cloud.Coverage{
		Provider:      cloud.Provider(coverage.Provider),
		Category:      coverage.Category,
		Status:        cloud.CoverageStatus(coverage.Status),
		ResourceCount: coverage.ResourceCount,
		Message:       coverage.Message,
		StartedAt:     coverage.StartedAt,
		CompletedAt:   coverage.CompletedAt,
		DurationMs:    coverage.DurationMs,
	}
	report.AWSComputeOptimizerAssessment = assessment
	report.AddCoverage(coverage)

	moduleStatus := checks.ModuleCompleted
	moduleMessage := "AWS Compute Optimizer assessment completed."
	if coverage.Status == checks.CoveragePartial {
		moduleMessage = "AWS Compute Optimizer assessment completed with partial recommendation data."
	} else if err != nil || coverage.Status == checks.CoverageError ||
		coverage.Status == checks.CoveragePermissionDenied {
		moduleStatus = checks.ModuleFailed
		moduleMessage = "AWS Compute Optimizer assessment could not be completed: " + coverage.Message
	} else if coverage.Status != checks.CoverageCompleted {
		moduleMessage = "AWS Compute Optimizer assessment completed with coverage status: " + string(coverage.Status) + "."
	}

	report.AddModule(checks.ModuleResult{
		Name:        "aws_compute_optimizer",
		Status:      moduleStatus,
		Message:     moduleMessage,
		StartedAt:   started,
		CompletedAt: completed,
		DurationMs:  completed.Sub(started).Milliseconds(),
	})
}

func runAWSIAMAssessment(
	ctx context.Context,
	report *checks.Report,
	config Config,
) {
	started := time.Now().UTC()
	accountID := report.CloudInventory.AccountID

	assessment := &cloud.AWSIAMAssessment{
		Provider:        cloud.ProviderAWS,
		AccountID:       accountID,
		Status:          cloud.CoverageError,
		Users:           []cloud.AWSIAMUser{},
		Groups:          []cloud.AWSIAMGroup{},
		Roles:           []cloud.AWSIAMRole{},
		ManagedPolicies: []cloud.AWSIAMManagedPolicy{},
	}

	var err error
	if accountID == "" {
		err = fmt.Errorf("AWS account ID is unavailable; IAM assessment was not run")
	} else {
		assessment, err = config.AWSIAMAssessor.Assess(ctx, accountID)
		if assessment == nil {
			if err == nil {
				err = fmt.Errorf("AWS IAM assessor returned a nil assessment")
			}
			assessment = &cloud.AWSIAMAssessment{
				Provider:        cloud.ProviderAWS,
				AccountID:       accountID,
				Status:          cloud.CoverageError,
				Users:           []cloud.AWSIAMUser{},
				Groups:          []cloud.AWSIAMGroup{},
				Roles:           []cloud.AWSIAMRole{},
				ManagedPolicies: []cloud.AWSIAMManagedPolicy{},
			}
		}
	}

	completed := time.Now().UTC()
	if assessment.Provider == "" {
		assessment.Provider = cloud.ProviderAWS
	}
	if assessment.AccountID == "" {
		assessment.AccountID = accountID
	}

	addCoverage := func(source *cloud.Coverage, category string) {
		if source.Provider == "" {
			source.Provider = cloud.ProviderAWS
		}
		if source.Category == "" {
			source.Category = category
		}
		if source.Status == "" {
			source.Status = cloud.CoverageError
		}
		if source.StartedAt.IsZero() {
			source.StartedAt = started
		}
		if source.CompletedAt.IsZero() {
			source.CompletedAt = completed
		}
		if source.DurationMs == 0 {
			source.DurationMs = completed.Sub(started).Milliseconds()
		}
		if err != nil && source.Message == "" {
			source.Message = err.Error()
		}

		report.AddCoverage(checks.Coverage{
			Provider:      string(source.Provider),
			Category:      source.Category,
			Status:        checks.CoverageStatus(source.Status),
			ResourceCount: source.ResourceCount,
			Message:       source.Message,
			StartedAt:     source.StartedAt,
			CompletedAt:   source.CompletedAt,
			DurationMs:    source.DurationMs,
		})
	}

	if accountID == "" {
		message := err.Error()
		assessment.Status = cloud.CoverageError
		assessment.IdentityCoverage = cloud.Coverage{
			Provider: cloud.ProviderAWS, Category: "iam_account_identity",
			Status: cloud.CoverageError, Message: message,
		}
		assessment.AuthorizationCoverage = cloud.Coverage{
			Provider: cloud.ProviderAWS, Category: "iam_authorization_details",
			Status: cloud.CoverageError, Message: message,
		}
		assessment.SummaryCoverage = cloud.Coverage{
			Provider: cloud.ProviderAWS, Category: "iam_account_summary",
			Status: cloud.CoverageError, Message: message,
		}
		assessment.CredentialReportCoverage = cloud.Coverage{
			Provider: cloud.ProviderAWS, Category: "iam_credential_report",
			Status: cloud.CoverageError, Message: message,
		}
		assessment.PasswordPolicyCoverage = cloud.Coverage{
			Provider: cloud.ProviderAWS, Category: "iam_password_policy",
			Status: cloud.CoverageError, Message: message,
		}
	}

	addCoverage(&assessment.IdentityCoverage, "iam_account_identity")
	addCoverage(&assessment.AuthorizationCoverage, "iam_authorization_details")
	addCoverage(&assessment.SummaryCoverage, "iam_account_summary")
	addCoverage(&assessment.CredentialReportCoverage, "iam_credential_report")
	addCoverage(&assessment.PasswordPolicyCoverage, "iam_password_policy")

	report.AWSIAMAssessment = assessment
	checks.RunAWSIAMChecks(report, assessment)

	moduleStatus := checks.ModuleCompleted
	moduleMessage := "AWS IAM assessment completed."
	switch {
	case err != nil || assessment.Status == cloud.CoverageError ||
		assessment.Status == cloud.CoveragePermissionDenied:
		moduleStatus = checks.ModuleFailed
		moduleMessage = "AWS IAM assessment could not be fully completed: " + errMessage(err, assessment.Status)
	case assessment.Status == cloud.CoveragePartial:
		moduleMessage = "AWS IAM assessment completed with partial identity or authorization coverage."
	case assessment.Status != cloud.CoverageCompleted:
		moduleMessage = "AWS IAM assessment completed with coverage status: " + string(assessment.Status) + "."
	}

	report.AddModule(checks.ModuleResult{
		Name:        "aws_iam",
		Status:      moduleStatus,
		Message:     moduleMessage,
		StartedAt:   started,
		CompletedAt: completed,
		DurationMs:  completed.Sub(started).Milliseconds(),
	})
}

func errMessage(err error, status cloud.CoverageStatus) string {
	if err != nil {
		return err.Error()
	}
	return string(status)
}

func runCloudDiscovery(
	ctx context.Context,
	report *checks.Report,
	config Config,
) {
	started := time.Now().UTC()

	if config.CloudCollector == nil {
		completed := time.Now().UTC()

		report.AddModule(checks.ModuleResult{
			Name:        "cloud_discovery",
			Status:      checks.ModuleFailed,
			Message:     "A cloud project was specified, but no cloud collector was configured.",
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		})
		return
	}

	inventory, err := config.CloudCollector.Discover(ctx, config.CloudConfig)
	completed := time.Now().UTC()

	// Preserve any inventory and coverage returned, even if discovery
	// reports an error.
	report.CloudInventory = &inventory
	switch inventory.Provider {
	case cloud.ProviderGCP:
		checks.RunGCPChecks(report, inventory)

	case cloud.ProviderAWS:
		resourceGraph := graph.BuildAWS(inventory)
		report.ResourceGraph = &resourceGraph
		checks.RunAWSChecks(report, inventory)

	case cloud.ProviderAzure:
		// Azure security checks will be implemented separately.

	default:
		// Unknown providers retain their inventory and coverage,
		// but no provider-specific checks are executed.
	}

	for _, item := range inventory.Coverage {
		report.AddCoverage(checks.Coverage{
			Provider:      string(item.Provider),
			Category:      item.Category,
			Status:        checks.CoverageStatus(item.Status),
			ResourceCount: item.ResourceCount,
			Message:       item.Message,
			StartedAt:     item.StartedAt,
			CompletedAt:   item.CompletedAt,
			DurationMs:    item.DurationMs,
		})
	}

	moduleStatus := checks.ModuleCompleted
	moduleMessage := "Cloud resource discovery completed."

	if err != nil {
		moduleStatus = checks.ModuleFailed
		moduleMessage = "Cloud resource discovery failed: " + err.Error()
	} else {
		for _, item := range inventory.Coverage {
			if item.Status != cloud.CoverageCompleted &&
				item.Status != cloud.CoverageNoData {
				moduleMessage = "Cloud discovery completed with collection coverage gaps."
				break
			}
		}
	}

	report.AddModule(checks.ModuleResult{
		Name:        "cloud_discovery",
		Status:      moduleStatus,
		Message:     moduleMessage,
		StartedAt:   started,
		CompletedAt: completed,
		DurationMs:  completed.Sub(started).Milliseconds(),
	})
}
