package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/reporting"
	"github.com/spf13/cobra"
)

var (
	kubernetesFormat     string
	kubernetesOutputHTML string
)

var kubernetesCmd = &cobra.Command{
	Use:   "kubernetes",
	Short: "Run Kubernetes security and health checks",
	Long:  "Collect Kubernetes cluster inventory and run read-only Kubernetes security checks.",
	RunE: func(cmd *cobra.Command, args []string) error {
		format := strings.ToLower(strings.TrimSpace(kubernetesFormat))
		if format != "json" && format != "text" {
			return fmt.Errorf("unsupported format %q: use json or text", kubernetesFormat)
		}

		report, inventory := checks.RunKubernetesChecksWithInventory()
		report.Normalize()

		if strings.TrimSpace(kubernetesOutputHTML) != "" {
			htmlReport, err := reporting.RenderKubernetesHTML(report, inventory)
			if err != nil {
				return fmt.Errorf("generate Kubernetes HTML report: %w", err)
			}
			if err := os.WriteFile(kubernetesOutputHTML, htmlReport, 0600); err != nil {
				return fmt.Errorf("write Kubernetes HTML report %q: %w", kubernetesOutputHTML, err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Kubernetes HTML report saved: %s\n", kubernetesOutputHTML)
		}
		switch format {
		case "json":
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(report)

		case "text":
			out := cmd.OutOrStdout()

			fmt.Fprintf(out, "Kubernetes health: %s\n", report.OverallStatus)
			fmt.Fprintf(
				out,
				"Passed: %d | Warnings: %d | Critical: %d | Errors: %d\n\n",
				report.Summary.Passed,
				report.Summary.Warnings,
				report.Summary.Critical,
				report.Summary.Errors,
			)

			for _, finding := range report.Findings {
				fmt.Fprintf(
					out,
					"[%s] %s: %s\n",
					strings.ToUpper(string(finding.Status)),
					finding.ID,
					finding.Message,
				)

				if finding.Recommendation != "" {
					fmt.Fprintf(out, "  Recommendation: %s\n", finding.Recommendation)
				}
			}

			return nil

		default:
			return fmt.Errorf(
				"unsupported format %q: use json or text",
				kubernetesFormat,
			)
		}
	},
}

func init() {
	kubernetesCmd.Flags().StringVar(
		&kubernetesFormat,
		"format",
		"text",
		"Output format: text or json",
	)

	kubernetesCmd.Flags().StringVar(
		&kubernetesOutputHTML,
		"output-html",
		"",
		"Write a standalone Kubernetes HTML audit report to this file",
	)

	rootCmd.AddCommand(kubernetesCmd)
}
