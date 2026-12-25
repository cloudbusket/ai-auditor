package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/audit"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/reporting"
	"github.com/spf13/cobra"
)

var (
	scanTarget        string
	scanFormat        string
	scanTimeout       time.Duration
	scanCloudProject  string
	scanCloudProvider string
	scanAWSRegion     string
	scanFailOn        string
	scanOutputHTML    string
	scanQualityCheck  bool
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run a consolidated infrastructure and application audit",
	Long: `Run host, Docker, Kubernetes and optional application dependency
security checks and combine their findings into one audit report.`,

	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		if err := validateFailOnThreshold(scanFailOn); err != nil {
			return err
		}

		if !strings.EqualFold(scanFormat, "json") &&
			!strings.EqualFold(scanFormat, "text") {
			return fmt.Errorf("unsupported format %q: use json or text", scanFormat)
		}

		fmt.Fprintln(cmd.ErrOrStderr(), "Starting CloudBusket AI Auditor scan...")

		scanner, err := prepareSnyk(
			ctx,
			cmd.InOrStdin(),
			cmd.OutOrStdout(),
			cmd.ErrOrStderr(),
			strings.EqualFold(scanFormat, "text") &&
				isInteractiveInput(cmd.InOrStdin()),
		)
		if err != nil {
			return err
		}
		var cloudCollector cloud.Collector
		var awsCostAssessor audit.AWSCostAssessor
		var awsComputeOptimizerAssessor audit.AWSComputeOptimizerAssessor

		var awsIAMAssessor audit.AWSIAMAssessor
		selection, err := resolveCloudProvider(scanCloudProvider, scanCloudProject)
		if err != nil {
			return err
		}

		if selection.enabled {
			switch selection.provider {
			case "gcp":
				collector, err := cloud.NewGCPCollector(ctx)
				if err != nil {
					return fmt.Errorf("initialize GCP cloud collector: %w", err)
				}
				cloudCollector = collector

			case "aws":
				collector, err := cloud.NewAWSCollector(ctx, scanAWSRegion)
				if err != nil {
					return fmt.Errorf("initialize AWS cloud collector: %w", err)
				}
				cloudCollector = collector

				costAssessor, err := cloud.NewAWSCostCollector(
					ctx,
					cloud.AWSCostOptimizationHubRegion,
				)
				if err != nil {
					awsCostAssessor = awsCostInitErrorAssessor{
						err:    err,
						region: cloud.AWSCostOptimizationHubRegion,
					}
				} else {
					awsCostAssessor = costAssessor
				}

				computeOptimizerAssessor, err := cloud.NewAWSComputeOptimizerCollector(
					ctx,
					scanAWSRegion,
				)
				if err != nil {
					awsComputeOptimizerAssessor = awsComputeOptimizerInitErrorAssessor{
						err:    err,
						region: scanAWSRegion,
					}
				} else {
					awsComputeOptimizerAssessor = computeOptimizerAssessor
				}

				iamAssessor, err := cloud.NewAWSIAMCollector(ctx, scanAWSRegion)
				if err != nil {
					awsIAMAssessor = awsIAMInitErrorAssessor{err: err}
				} else {
					awsIAMAssessor = iamAssessor
				}
			}
		}

		report := audit.Run(ctx, scanner, audit.Config{
			TargetPath:                  scanTarget,
			Timeout:                     scanTimeout,
			CloudCollector:              cloudCollector,
			AWSCostAssessor:             awsCostAssessor,
			AWSComputeOptimizerAssessor: awsComputeOptimizerAssessor,
			AWSIAMAssessor:              awsIAMAssessor,
			CloudConfig: cloud.Config{
				ProjectID: selection.projectID,
			},
		})

		report.Normalize()

		var qualityDiagnostics []checks.QualityDiagnostic
		if scanQualityCheck {
			qualityDiagnostics = checks.ValidateQuality(report)
		}

		if strings.TrimSpace(scanOutputHTML) != "" {
			htmlReport, err := reporting.RenderHTML(report)
			if err != nil {
				return fmt.Errorf("generate HTML report: %w", err)
			}
			if err := os.WriteFile(scanOutputHTML, htmlReport, 0600); err != nil {
				return fmt.Errorf("write HTML report %q: %w", scanOutputHTML, err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "HTML report saved: %s\n", scanOutputHTML)
		}

		policyBreached, err := shouldFailOn(report, scanFailOn)
		if err != nil {
			return err
		}

		switch strings.ToLower(scanFormat) {
		case "json":
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if scanQualityCheck {
				output := struct {
					Report  checks.Report              `json:"report"`
					Quality []checks.QualityDiagnostic `json:"quality"`
				}{
					Report:  report,
					Quality: qualityDiagnostics,
				}
				if err := enc.Encode(output); err != nil {
					return err
				}
			} else if err := enc.Encode(report); err != nil {
				return err
			}

		case "text":
			out := cmd.OutOrStdout()

			fmt.Fprintln(out, "\nCloudBusket AI Auditor")
			fmt.Fprintln(out, "======================")
			fmt.Fprintf(out, "Overall status: %s\n",
				strings.ToUpper(string(report.OverallStatus)))
			fmt.Fprintf(out, "Passed: %d | Warnings: %d | Critical: %d | Errors: %d\n\n",
				report.Summary.Passed,
				report.Summary.Warnings,
				report.Summary.Critical,
				report.Summary.Errors,
			)

			fmt.Fprintln(out, "Module execution:")
			for _, module := range report.Modules {
				fmt.Fprintf(out, "[%s] %s: %s (%d ms)\n",
					strings.ToUpper(string(module.Status)),
					module.Name,
					module.Message,
					module.DurationMs,
				)
			}

			fmt.Fprintln(out, "\nFindings:")
			for _, finding := range report.Findings {
				fmt.Fprintf(out, "[%s] %s [%s] %s\n",
					strings.ToUpper(string(finding.Status)),
					finding.ID,
					finding.Category,
					finding.Message,
				)

				if finding.Asset != "" {
					fmt.Fprintf(out, "  Asset: %s\n", finding.Asset)
				}

				if finding.Recommendation != "" {
					fmt.Fprintf(out, "  Recommendation: %s\n",
						finding.Recommendation)
				}
			}

			fmt.Fprintf(out, "\nTotal findings: %d\n", len(report.Findings))

			if scanQualityCheck {
				fmt.Fprintln(out, "\nReport quality:")
				if len(qualityDiagnostics) == 0 {
					fmt.Fprintln(out, "  No report-quality issues detected.")
				} else {
					for _, diagnostic := range qualityDiagnostics {
						fmt.Fprintf(out, "  [%s] %s (%s)\n",
							diagnostic.Code,
							diagnostic.Message,
							diagnostic.Severity,
						)
					}
				}
			}

		}

		if policyBreached {
			return &exitCodeError{
				code: 2,
				message: fmt.Sprintf(
					"Security policy failed: findings meet the --fail-on %s threshold.",
					strings.ToLower(strings.TrimSpace(scanFailOn)),
				),
			}
		}

		return nil
	},
}

func init() {
	scanCmd.Flags().StringVar(
		&scanTarget,
		"target",
		".",
		"Application project directory to scan",
	)
	scanCmd.Flags().StringVar(
		&scanFormat,
		"format",
		"text",
		"Output format: text or json",
	)
	scanCmd.Flags().DurationVar(
		&scanTimeout,
		"timeout",
		5*time.Minute,
		"Maximum application scanner execution time",
	)
	scanCmd.Flags().StringVar(
		&scanCloudProject,
		"cloud-project",
		"",
		"GCP project ID to include in the cloud discovery assessment",
	)

	scanCmd.Flags().StringVar(
		&scanCloudProvider,
		"cloud-provider",
		"",
		"Cloud provider to assess: gcp, aws, or none",
	)
	scanCmd.Flags().StringVar(
		&scanAWSRegion,
		"aws-region",
		"",
		"AWS region (defaults to AWS SDK configuration)",
	)
	scanCmd.Flags().StringVar(
		&scanFailOn,
		"fail-on",
		"none",
		"Fail with exit code 2 when findings meet this severity threshold (none, critical, high, medium, low)",
	)
	scanCmd.Flags().StringVar(
		&scanOutputHTML,
		"output-html",
		"",
		"Write a standalone HTML audit report to this file",
	)

	scanCmd.Flags().BoolVar(
		&scanQualityCheck,
		"quality-check",
		false,
		"Include report-quality diagnostics (does not affect security policy)",
	)

	rootCmd.AddCommand(scanCmd)
}
