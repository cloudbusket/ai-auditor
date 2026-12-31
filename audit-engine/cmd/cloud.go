package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/audit"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/reporting"
	"github.com/spf13/cobra"
)

var (
	cloudProvider                string
	cloudProject                 string
	cloudAWSRegion               string
	cloudFormat                  string
	cloudFailOn                  string
	cloudOutputHTML              string
	cloudQualityCheck            bool
	cloudIncludeIAMPolicyHistory bool
)

var cloudCmd = &cobra.Command{
	Use:   "cloud",
	Short: "Run a cloud-only infrastructure assessment",
	Long: `Assess cloud infrastructure without running host, Docker,
Kubernetes, or application security checks.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()

		if err := validateFailOnThreshold(cloudFailOn); err != nil {
			return err
		}
		if !strings.EqualFold(cloudFormat, "json") &&
			!strings.EqualFold(cloudFormat, "text") {
			return fmt.Errorf("unsupported format %q: use json or text", cloudFormat)
		}

		selection, err := resolveCloudProvider(cloudProvider, cloudProject)
		if err != nil {
			return err
		}
		if !selection.enabled {
			return fmt.Errorf("cloud assessment requires --cloud-provider aws or --cloud-provider gcp")
		}

		fmt.Fprintln(cmd.ErrOrStderr(), "Starting CloudBusket AI Auditor cloud assessment...")

		components, err := initializeCloudAssessors(ctx, selection, cloudAWSRegion)
		if err != nil {
			return err
		}

		report := audit.Run(ctx, nil, audit.Config{
			CloudOnly:                   true,
			CloudCollector:              components.collector,
			AWSCostAssessor:             components.costAssessor,
			AWSComputeOptimizerAssessor: components.computeOptimizerAssessor,
			AWSIAMAssessor:              components.iamAssessor,
			CloudConfig: cloud.Config{
				ProjectID: components.projectID,
			},
		})
		report.Normalize()

		var qualityDiagnostics []checks.QualityDiagnostic
		if cloudQualityCheck {
			qualityDiagnostics = checks.ValidateQuality(report)
		}

		if cloudOutputHTML != "" {
			htmlReport, err := reporting.RenderHTML(report)
			if err != nil {
				return fmt.Errorf("render HTML report: %w", err)
			}
			if err := os.WriteFile(cloudOutputHTML, htmlReport, 0600); err != nil {
				return fmt.Errorf("write HTML report %q: %w", cloudOutputHTML, err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "HTML report saved: %s\n", cloudOutputHTML)
		}

		policyBreached, err := shouldFailOn(report, cloudFailOn)
		if err != nil {
			return err
		}

		switch strings.ToLower(cloudFormat) {
		case "json":
			outputReport := cloudJSONOutputReport(report, cloudIncludeIAMPolicyHistory)

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if cloudQualityCheck {
				output := struct {
					Report  checks.Report              `json:"report"`
					Quality []checks.QualityDiagnostic `json:"quality"`
				}{
					Report:  outputReport,
					Quality: qualityDiagnostics,
				}
				if err := enc.Encode(output); err != nil {
					return err
				}
			} else if err := enc.Encode(outputReport); err != nil {
				return err
			}

		case "text":
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "\nCloudBusket AI Auditor — Cloud Assessment")
			fmt.Fprintln(out, "=========================================")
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
					fmt.Fprintf(out, "  Recommendation: %s\n", finding.Recommendation)
				}
			}

			fmt.Fprintf(out, "\nTotal findings: %d\n", len(report.Findings))
			if cloudQualityCheck {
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
					strings.ToLower(strings.TrimSpace(cloudFailOn)),
				),
			}
		}

		return nil
	},
}

func init() {
	cloudCmd.Flags().StringVar(&cloudProvider, "cloud-provider", "", "Cloud provider to assess: aws or gcp")
	cloudCmd.Flags().StringVar(&cloudProject, "cloud-project", "", "GCP project ID")
	cloudCmd.Flags().StringVar(&cloudAWSRegion, "aws-region", "", "AWS region (defaults to AWS SDK configuration)")
	cloudCmd.Flags().StringVar(&cloudFormat, "format", "text", "Output format: text or json")
	cloudCmd.Flags().StringVar(&cloudFailOn, "fail-on", "none", "Fail with exit code 2 at this severity threshold (none, critical, high, medium, low)")
	cloudCmd.Flags().StringVar(&cloudOutputHTML, "output-html", "", "Write a standalone HTML audit report to this file")
	cloudCmd.Flags().BoolVar(&cloudQualityCheck, "quality-check", false, "Include report-quality diagnostics")
	cloudCmd.Flags().BoolVar(&cloudIncludeIAMPolicyHistory, "include-iam-policy-history", false, "Include all historical AWS managed-policy documents in JSON output")
	rootCmd.AddCommand(cloudCmd)
}
func cloudJSONOutputReport(report checks.Report, includeIAMPolicyHistory bool) checks.Report {
	if includeIAMPolicyHistory {
		return report
	}
	return checks.CompactIAMPolicyHistory(report)
}
