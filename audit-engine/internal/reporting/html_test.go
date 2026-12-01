package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
)

func TestRenderHTMLIncludesExecutiveSummaryAndFindings(t *testing.T) {
	score := 90

	report := checks.Report{
		GeneratedAt:   time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
		OverallStatus: checks.StatusWarning,
		Summary:       checks.Summary{Passed: 10, Warnings: 2, Critical: 1, Errors: 0},
		Modules: []checks.ModuleResult{
			{Name: "Host", Status: checks.ModuleCompleted, Message: "Host checks completed"},
			{Name: "Docker", Status: checks.ModuleSkipped, Message: "Docker not available"},
		},
		Coverage: []checks.Coverage{
			{
				Provider: "GCP",
				Category: "Compute",
				Status:   checks.CoverageCompleted,
				Message:  "Compute resources assessed",
			},
		},
		Findings: []checks.Finding{
			{
				ID:             "HOST001",
				Category:       "SSH",
				Asset:          "test-host",
				Status:         checks.StatusWarning,
				Severity:       "critical",
				Message:        "SSH configuration requires attention",
				Description:    "SSH service configuration was reviewed",
				Recommendation: "Review SSH configuration and restrict access",
				RiskScore:      &score,
				RiskBand:       "critical",
				RiskPriority:   "immediate",
				Explanation: &checks.FindingExplanation{
					WhyItMatters:         "Unauthorized access may be possible",
					TechnicalExplanation: "The SSH configuration exposes a risk",
					BusinessImpact:       "Potential compromise of infrastructure",
					ImpactConfidence:     "evidence-backed",
					RemediationRationale: "Reducing access exposure lowers risk",
				},
				Evidence: map[string]any{
					"port": 22,
				},
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)

	required := []string{
		"CloudBusket AI Auditor",
		"Executive Summary",
		"Risk Overview",
		"Priority Actions",
		"Audit Coverage",
		"Detailed Findings",
		"HOST001",
		"SSH configuration requires attention",
		"Unauthorized access may be possible",
		"Potential compromise of infrastructure",
		"Review SSH configuration and restrict access",
		"90",
		"Host",
		"Docker",
		"GCP",
		"Compute",
	}

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected content %q", value)
		}
	}
}

func TestRenderHTMLEscapesUntrustedFindingContent(t *testing.T) {
	report := checks.Report{
		GeneratedAt:   time.Now().UTC(),
		OverallStatus: checks.StatusWarning,
		Findings: []checks.Finding{
			{
				ID:      "TEST001",
				Message: `<script>alert("xss")</script>`,
				Asset:   `<img src=x onerror=alert(1)>`,
				Evidence: map[string]any{
					"input": `<script>malicious()</script>`,
				},
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)

	if strings.Contains(output, `<script>alert("xss")</script>`) {
		t.Error("report contains unescaped script content")
	}

	if strings.Contains(output, `<img src=x onerror=alert(1)>`) {
		t.Error("report contains unescaped HTML attribute injection")
	}

	if strings.Contains(output, `<script>malicious()</script>`) {
		t.Error("report contains unescaped evidence script")
	}
}

func TestRenderHTMLHandlesReportWithoutFindings(t *testing.T) {
	report := checks.Report{
		GeneratedAt:   time.Now().UTC(),
		OverallStatus: checks.StatusPass,
		Summary:       checks.Summary{Passed: 5},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)

	if !strings.Contains(output, "No findings") {
		t.Error("expected a no-findings message")
	}

	if !strings.Contains(output, "Executive Summary") {
		t.Error("expected executive summary in empty report")
	}
}
func TestRenderHTMLCoverageSummaryAndGaps(t *testing.T) {
	report := checks.Report{
		GeneratedAt:   time.Now().UTC(),
		OverallStatus: checks.StatusWarning,
		Coverage: []checks.Coverage{
			{
				Provider:      "GCP",
				Category:      "Compute",
				Status:        checks.CoverageCompleted,
				ResourceCount: 3,
				Message:       "Compute collection completed",
			},
			{
				Provider: "GCP",
				Category: "IAM",
				Status:   checks.CoveragePermissionDenied,
				Message:  "Permission denied while reading IAM",
			},
			{
				Provider: "AWS",
				Category: "EC2",
				Status:   checks.CoverageNoData,
				Message:  "No EC2 instances found",
			},
			{
				Provider: "GCP",
				Category: "Services",
				Status:   checks.CoveragePartial,
				Message:  "Some services could not be inspected",
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)

	required := []string{
		"Coverage summary",
		"Coverage records",
		"Completed",
		"No data",
		"Partial",
		"Permission denied",
		"Coverage gaps &amp; limitations",
		"Permission denied while reading IAM",
		"Some services could not be inspected",
	}

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected content %q", value)
		}
	}

	if strings.Contains(output, "No collection gaps were recorded") {
		t.Error("expected coverage gaps to be listed when gaps exist")
	}
}
