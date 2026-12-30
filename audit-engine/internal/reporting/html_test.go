package reporting

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/graph"
)

func TestCountRiskBandsSeparatesAssessmentBlocked(t *testing.T) {
	score := 70
	findings := []checks.Finding{
		{
			Status:    checks.StatusWarning,
			Severity:  "high",
			RiskScore: &score,
			RiskBand:  "very_high",
		},
		{
			Status:       checks.StatusError,
			Severity:     "high",
			RiskScore:    &score,
			RiskBand:     "very_high",
			RiskPriority: "urgent",
		},
	}

	counts := countRiskBands(findings)
	got := make(map[string]int)
	for _, item := range counts {
		got[item.Label] = item.Count
	}

	if got["Very High"] != 1 {
		t.Errorf("Very High count = %d, want 1", got["Very High"])
	}
	if got["Assessment Blocked"] != 1 {
		t.Errorf("Assessment Blocked count = %d, want 1", got["Assessment Blocked"])
	}
	if got["Unclassified"] != 0 {
		t.Errorf("Unclassified count = %d, want 0", got["Unclassified"])
	}
}

func TestCountPrioritiesSeparatesAssessmentBlocked(t *testing.T) {
	findings := []checks.Finding{
		{
			Status:       checks.StatusWarning,
			RiskPriority: "urgent",
		},
		{
			Status:       checks.StatusError,
			RiskPriority: "urgent",
		},
	}

	counts := countPriorities(findings)
	got := make(map[string]int)
	for _, item := range counts {
		got[item.Label] = item.Count
	}

	if got["Urgent"] != 1 {
		t.Errorf("Urgent count = %d, want 1", got["Urgent"])
	}
	if got["Assessment Blocked"] != 1 {
		t.Errorf("Assessment Blocked count = %d, want 1", got["Assessment Blocked"])
	}
	if got["Manual Review"] != 0 {
		t.Errorf("Manual Review count = %d, want 0", got["Manual Review"])
	}
}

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
					"port":              22,
					"attachment_source": "direct_managed_policy_attachment",
					"principal_groups":  []string{"operators", "developers"},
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
		"attachment_source",
		"direct_managed_policy_attachment",
		"principal_groups",
		"operators",
		"developers",
	}

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected content %q", value)
		}
	}
}

func TestRenderHTMLDoesNotScoreLegacyAssessmentErrors(t *testing.T) {
	score := 95
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		Findings: []checks.Finding{
			{
				ID:           "TEST-ERROR",
				Status:       checks.StatusError,
				Severity:     "critical",
				Message:      "Resource collection failed",
				RiskScore:    &score,
				RiskBand:     "very_high",
				RiskPriority: "urgent",
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)
	if strings.Contains(output, "Risk score:</strong> 95") ||
		strings.Contains(output, "<strong>Risk:</strong> 95") {
		t.Error("assessment error was rendered with a numeric security-risk score")
	}
	if !strings.Contains(output, "Assessment Blocked") {
		t.Error("assessment error was not classified as Assessment Blocked")
	}
	findingStart := strings.Index(output, "TEST-ERROR")
	if findingStart < 0 {
		t.Fatal("rendered report is missing TEST-ERROR")
	}
	findingEnd := strings.Index(output[findingStart:], "</section>")
	if findingEnd < 0 {
		findingEnd = len(output) - findingStart
	}
	findingHTML := output[findingStart : findingStart+findingEnd]
	if strings.Contains(findingHTML, "urgent") ||
		strings.Contains(findingHTML, "very_high") ||
		strings.Contains(findingHTML, "Very High") {
		t.Error("assessment error retained stale risk classification in finding markup")
	}
}

func TestRenderHTMLSeparatesAssessmentBlockedFromSecurityPriority(t *testing.T) {
	confirmedScore := 70
	blockedScore := 95

	report := checks.Report{
		GeneratedAt:   time.Now().UTC(),
		OverallStatus: checks.StatusError,
		Findings: []checks.Finding{
			{
				ID:             "CONFIRMED001",
				Status:         checks.StatusWarning,
				Severity:       "high",
				Message:        "Confirmed high-severity configuration issue",
				Recommendation: "Correct the confirmed configuration issue",
				RiskScore:      &confirmedScore,
				RiskBand:       "very_high",
				RiskPriority:   "urgent",
			},
			{
				ID:             "BLOCKED001",
				Status:         checks.StatusError,
				Severity:       "critical",
				Message:        "Collection failed for a resource",
				Recommendation: "Retry collection after correcting access",
				RiskScore:      &blockedScore,
				RiskBand:       "very_high",
				RiskPriority:   "urgent",
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}
	output := string(html)

	for _, required := range []string{
		"Assessment Blocked — 1 record(s)",
		"not confirmed security exposures",
		"excluded from security-risk ranking and remediation action generation",
		"Severity describes the seriousness of the assessed issue",
		"Confirmed high-severity configuration issue",
		"Collection failed for a resource",
		"Correct the confirmed configuration issue",
		"Retry collection after correcting access",
	} {
		if !strings.Contains(output, required) {
			t.Errorf("HTML report missing expected content %q", required)
		}
	}

	executiveStart := strings.Index(output, "<h2>Executive Summary</h2>")
	riskStart := strings.Index(output, "<h2>Risk Overview</h2>")
	if executiveStart < 0 || riskStart < 0 || riskStart <= executiveStart {
		t.Fatal("could not locate Executive Summary and Risk Overview sections")
	}
	executiveHTML := output[executiveStart:riskStart]
	if !strings.Contains(executiveHTML, "recorded 1 finding(s) from assessed checks: 0 critical, 1 high") {
		t.Errorf("executive summary incorrectly counts assessment errors as security findings: %s", executiveHTML)
	}
	if !strings.Contains(executiveHTML, "1 assessment-blocked record(s)") {
		t.Errorf("executive summary does not disclose the blocked assessment: %s", executiveHTML)
	}

	actionsStart := strings.Index(output, "<h2>Priority Actions</h2>")
	highestStart := strings.Index(output, "<h2>Highest-Risk Findings</h2>")
	if actionsStart < 0 || highestStart < 0 || highestStart <= actionsStart {
		t.Fatal("could not locate Priority Actions and Highest-Risk Findings sections")
	}
	actionsHTML := output[actionsStart:highestStart]
	if !strings.Contains(actionsHTML, "Correct the confirmed configuration issue") {
		t.Error("priority actions omitted the confirmed finding recommendation")
	}
	if strings.Contains(actionsHTML, "Retry collection after correcting access") {
		t.Error("priority actions incorrectly include an assessment-blocked recommendation")
	}

	coverageStart := strings.Index(output, "<h2>Audit Coverage</h2>")
	if coverageStart < 0 || coverageStart <= highestStart {
		t.Fatal("could not locate Audit Coverage after Highest-Risk Findings")
	}
	highestHTML := output[highestStart:coverageStart]
	if strings.Contains(highestHTML, "BLOCKED001") {
		t.Error("assessment-blocked finding incorrectly appears in Highest-Risk Findings")
	}
	if !strings.Contains(highestHTML, "CONFIRMED001") {
		t.Error("confirmed security finding is missing from Highest-Risk Findings")
	}

	detailsStart := strings.Index(output, "<h2>Detailed Findings</h2>")
	limitationsStart := strings.Index(output, "<h2>Report Limitations</h2>")
	if detailsStart < 0 || limitationsStart < 0 || limitationsStart <= detailsStart {
		t.Fatal("could not locate Detailed Findings and Report Limitations sections")
	}
	detailsHTML := output[detailsStart:limitationsStart]
	if !strings.Contains(detailsHTML, "BLOCKED001") {
		t.Error("assessment-blocked finding disappeared from Detailed Findings")
	}
	if !strings.Contains(detailsHTML, "Assessment blocked:") {
		t.Error("detailed assessment-blocked finding lacks an explanation")
	}
	if !strings.Contains(detailsHTML, `<span class="pill">Assessment Blocked</span>`) {
		t.Error("detailed assessment-blocked finding lacks the Assessment Blocked badge")
	}
	blockedStart := strings.Index(detailsHTML, "BLOCKED001")
	if blockedStart < 0 {
		t.Fatal("could not locate BLOCKED001 in detailed findings")
	}
	blockedHeaderEnd := strings.Index(detailsHTML[blockedStart:], "</div>")
	if blockedHeaderEnd < 0 {
		t.Fatal("could not locate BLOCKED001 finding header boundary")
	}
	blockedHeader := detailsHTML[blockedStart : blockedStart+blockedHeaderEnd]
	if strings.Contains(blockedHeader, `<span class="pill">critical</span>`) ||
		strings.Contains(blockedHeader, `<span class="pill">Urgent</span>`) {
		t.Error("assessment-blocked finding displays stale severity or priority badges")
	}
	if strings.Contains(detailsHTML, "Risk score:</strong> 95/100") {
		t.Error("assessment-blocked finding retained a numeric risk score")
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

func TestSummarizeCoverageGroupsStandaloneAWSOrganizationsLimitations(t *testing.T) {
	records := []checks.Coverage{
		{
			Provider: "AWS",
			Category: "organizations_metadata",
			Status:   checks.CoverageNotConfigured,
			Message:  "DescribeOrganization failed: AWSOrganizationsNotInUseException",
		},
		{
			Provider: "AWS",
			Category: "organization_accounts",
			Status:   checks.CoverageNotConfigured,
			Message:  "AWS Organizations is not enabled for this account; organization account enumeration is unavailable",
		},
	}

	summary, gaps := summarizeCoverage(records)

	if summary.Total != 2 || summary.NotConfigured != 2 {
		t.Errorf("coverage counts = total %d, not configured %d; want 2 and 2",
			summary.Total, summary.NotConfigured)
	}
	if len(gaps) != 1 {
		t.Fatalf("gap count = %d, want 1", len(gaps))
	}
	if !strings.Contains(gaps[0].Category, "organizations_metadata") ||
		!strings.Contains(gaps[0].Category, "organization_accounts") {
		t.Errorf("grouped category = %q; expected both Organizations categories", gaps[0].Category)
	}
	if !strings.Contains(gaps[0].Message, "AWSOrganizationsNotInUseException") ||
		!strings.Contains(gaps[0].Message, "account enumeration is unavailable") {
		t.Errorf("grouped message lost source details: %q", gaps[0].Message)
	}
}

func TestSummarizeCoverageDoesNotGroupUnrelatedOrganizationsFailures(t *testing.T) {
	tests := []struct {
		name    string
		records []checks.Coverage
	}{
		{
			name: "permission denied",
			records: []checks.Coverage{
				{Provider: "AWS", Category: "organizations_metadata", Status: checks.CoveragePermissionDenied, Message: "AccessDenied"},
				{Provider: "AWS", Category: "organization_accounts", Status: checks.CoveragePartial, Message: "Enumeration not attempted"},
			},
		},
		{
			name: "unrelated not configured reason",
			records: []checks.Coverage{
				{Provider: "AWS", Category: "organizations_metadata", Status: checks.CoverageNotConfigured, Message: "AWS Organizations client is not configured"},
				{Provider: "AWS", Category: "organization_accounts", Status: checks.CoverageNotConfigured, Message: "AWS Organizations is not enabled for this account; organization account enumeration is unavailable"},
			},
		},
		{
			name: "different provider",
			records: []checks.Coverage{
				{Provider: "GCP", Category: "organizations_metadata", Status: checks.CoverageNotConfigured, Message: "AWSOrganizationsNotInUseException"},
				{Provider: "AWS", Category: "organization_accounts", Status: checks.CoverageNotConfigured, Message: "AWS Organizations is not enabled for this account; organization account enumeration is unavailable"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, gaps := summarizeCoverage(tt.records)
			if len(gaps) != 2 {
				t.Errorf("gap count = %d, want 2; unrelated failures must remain separate", len(gaps))
			}
		})
	}
}

func TestRenderHTMLAWSCostOptimization(t *testing.T) {
	usd := "USD"
	eur := "EUR"
	zero := float64(0)
	savingsUSD := float64(12.50)
	savingsEUR := float64(3.25)
	savingsUnknown := float64(4.00)
	savingsPercentage := float64(14.76)
	resource := "i-1234567890"
	action := "Rightsize"
	region := "ap-south-1"

	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSCostAssessment: &cloud.AWSCostAssessment{
			Provider:         cloud.ProviderAWS,
			AccountID:        "123456789012",
			Region:           "us-east-1",
			EnrollmentStatus: "Active",
			Status:           cloud.CoverageCompleted,
			Recommendations: []cloud.AWSCostRecommendation{
				{
					ResourceID:                 &resource,
					ActionType:                 &action,
					Region:                     &region,
					CurrencyCode:               &usd,
					EstimatedMonthlySavings:    &zero,
					EstimatedSavingsPercentage: &zero,
				},
				{
					CurrencyCode:               &usd,
					EstimatedMonthlySavings:    &savingsUSD,
					EstimatedSavingsPercentage: &savingsPercentage,
				},
				{
					CurrencyCode:            &eur,
					EstimatedMonthlySavings: &savingsEUR,
				},
				{
					EstimatedMonthlySavings: &savingsUnknown,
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
		"AWS Cost Optimization",
		"Recommendations",
		"Assessment status",
		"Enrollment",
		"Estimated monthly savings by currency",
		"USD",
		"EUR",
		"Currency not supplied",
		"12.50",
		"3.25",
		"4.00",
		"0.00 USD",
		"i-1234567890",
		"Rightsize",
		"ap-south-1",
		"Estimated savings percentage:</strong> 0.00%",
		"Estimated savings percentage:</strong> 14.76%",
		"Estimated savings percentage:</strong> Not provided",
	}
	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing AWS cost content %q", value)
		}
	}

	if strings.Contains(output, "Not provided</td><td>0.00") {
		t.Error("missing monetary values must not be represented as zero")
	}
}

func TestRenderHTMLAWSCostNoRecommendations(t *testing.T) {
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSCostAssessment: &cloud.AWSCostAssessment{
			Provider:         cloud.ProviderAWS,
			EnrollmentStatus: "Active",
			Status:           cloud.CoverageNoData,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "cost_optimization_hub",
				Status:   cloud.CoverageNoData,
				Message:  "No recommendations returned for this account",
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}
	output := string(html)

	for _, value := range []string{
		"AWS Cost Optimization",
		"No recommendations were returned by Cost Optimization Hub",
		"No recommendations returned for this account",
		"zero potential savings",
	} {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected no-recommendations content %q", value)
		}
	}

	if strings.Contains(output, "Estimated monthly savings by currency") {
		t.Error("savings totals should not be displayed when there are no recommendations")
	}
	if strings.Contains(output, "0.00") {
		t.Error("empty recommendations must not be presented as zero savings")
	}
}

func TestRenderHTMLOmitsAWSCostSectionWhenAssessmentMissing(t *testing.T) {
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	if strings.Contains(string(html), "AWS Cost Optimization") {
		t.Error("AWS Cost Optimization section should be omitted without an assessment")
	}
}

func TestRenderHTMLEscapesUntrustedAWSCostContent(t *testing.T) {
	malicious := `<script>alert("cost-xss")</script>`
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSCostAssessment: &cloud.AWSCostAssessment{
			Provider: cloud.ProviderAWS,
			Status:   cloud.CoverageCompleted,
			Recommendations: []cloud.AWSCostRecommendation{
				{
					ActionType: &malicious,
				},
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)
	if strings.Contains(output, malicious) {
		t.Error("report contains unescaped AWS recommendation content")
	}
	if !strings.Contains(output, "&lt;script&gt;") {
		t.Error("expected AWS recommendation content to be HTML-escaped")
	}
}

func TestRenderHTMLAWSComputeOptimizer(t *testing.T) {
	instanceName := "production-api"
	instanceARN := "arn:aws:ec2:ap-south-1:123456789012:instance/i-0123456789abcdef0"
	currentType := "m5.2xlarge"
	recommendedType := "m6i.xlarge"
	accountID := "123456789012"
	currency := "USD"
	errorCode := "AccessDenied"
	errorID := "i-error"
	errorMessage := "One resource could not be assessed"
	refreshed := time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC)

	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSComputeOptimizerAssessment: &cloud.AWSComputeOptimizerAssessment{
			Provider:         cloud.ProviderAWS,
			AccountID:        accountID,
			Region:           "ap-south-1",
			EnrollmentStatus: "Active",
			EnrollmentReason: "Organization enrollment is active",
			Status:           cloud.CoveragePartial,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "compute_optimizer_ec2",
				Status:   cloud.CoveragePartial,
				Message:  "Some EC2 resources could not be assessed",
			},
			Recommendations: []cloud.AWSComputeOptimizerRecommendation{
				{
					AccountID:              &accountID,
					InstanceARN:            &instanceARN,
					InstanceName:           &instanceName,
					CurrentInstanceType:    &currentType,
					Finding:                "OVER_PROVISIONED",
					FindingReasonCodes:     []string{"CPUOverprovisioned"},
					CurrentPerformanceRisk: "VeryLow",
					InstanceState:          "running",
					LookBackPeriodInDays:   14,
					LastRefreshTimestamp:   &refreshed,
					InferredWorkloadTypes:  []string{"WEB_SERVER"},
					UtilizationMetrics: []cloud.AWSComputeOptimizerMetric{
						{Name: "CPU", Statistic: "Maximum", Value: 72.5},
					},
					RecommendationOptions: []cloud.AWSComputeOptimizerOption{
						{
							Rank:            1,
							InstanceType:    &recommendedType,
							MigrationEffort: "Low",
							PerformanceRisk: 1.25,
							SavingsOpportunity: &cloud.AWSComputeOptimizerSavings{
								Currency:                  currency,
								EstimatedMonthlySavings:   125.50,
								SavingsOpportunityPercent: 35.0,
							},
							SavingsAfterDiscounts: &cloud.AWSComputeOptimizerSavings{
								Currency:                  currency,
								EstimatedMonthlySavings:   95.25,
								SavingsOpportunityPercent: 28.0,
							},
							ProjectedUtilizationMetrics: []cloud.AWSComputeOptimizerMetric{
								{Name: "CPU", Statistic: "Maximum", Value: 85.0},
							},
						},
					},
				},
			},
			Errors: []cloud.AWSComputeOptimizerError{
				{
					Code:       &errorCode,
					Identifier: &errorID,
					Message:    &errorMessage,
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
		"AWS Compute Optimizer",
		"EC2 recommendations",
		"Assessment status",
		"Enrollment",
		"Organization enrollment is active",
		accountID,
		"ap-south-1",
		instanceName,
		instanceARN,
		"m5.2xlarge",
		"m6i.xlarge",
		"OVER_PROVISIONED",
		"CPUOverprovisioned",
		"VeryLow",
		"WEB_SERVER",
		"Current utilization metrics",
		"Projected utilization metrics",
		"Maximum",
		"72.50",
		"85.00",
		"Rank:",
		"Low",
		"125.50 USD",
		"95.25 USD",
		"Resource-level errors",
		"AccessDenied",
		"i-error",
		errorMessage,
	}
	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing AWS Compute Optimizer content %q", value)
		}
	}
}

func TestRenderHTMLAWSComputeOptimizerMissingSavingsAndNoRecommendations(t *testing.T) {
	instanceName := "worker-without-savings"
	instanceType := "t3.large"

	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSComputeOptimizerAssessment: &cloud.AWSComputeOptimizerAssessment{
			Provider: cloud.ProviderAWS,
			Status:   cloud.CoverageCompleted,
			Recommendations: []cloud.AWSComputeOptimizerRecommendation{
				{
					InstanceName:        &instanceName,
					CurrentInstanceType: &instanceType,
					RecommendationOptions: []cloud.AWSComputeOptimizerOption{
						{
							Rank:         1,
							InstanceType: &instanceType,
						},
					},
				},
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}
	output := string(html)

	if !strings.Contains(output, "Estimated monthly savings:</strong> Not provided by AWS.") {
		t.Error("missing savings should be explicitly reported as not provided")
	}
	if !strings.Contains(output, "Estimated monthly savings after discounts:</strong> Not provided by AWS.") {
		t.Error("missing after-discount savings should be explicitly reported as not provided")
	}
	if strings.Contains(output, "0.00 USD") {
		t.Error("missing savings must not be represented as zero")
	}

	emptyReport := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSComputeOptimizerAssessment: &cloud.AWSComputeOptimizerAssessment{
			Provider: cloud.ProviderAWS,
			Status:   cloud.CoverageNoData,
			Coverage: cloud.Coverage{
				Provider: cloud.ProviderAWS,
				Category: "compute_optimizer_ec2",
				Status:   cloud.CoverageNoData,
				Message:  "No recommendations returned for this account",
			},
		},
	}

	emptyHTML, err := RenderHTML(emptyReport)
	if err != nil {
		t.Fatalf("RenderHTML() for empty assessment error = %v", err)
	}
	emptyOutput := string(emptyHTML)

	if !strings.Contains(emptyOutput, "No EC2 recommendations were returned by AWS Compute Optimizer") {
		t.Error("expected no-recommendations explanation")
	}
	if strings.Contains(emptyOutput, "0.00") {
		t.Error("empty recommendations must not be presented as zero savings")
	}
}

func TestRenderHTMLEscapesUntrustedAWSComputeOptimizerContent(t *testing.T) {
	malicious := `<script>alert("compute-optimizer-xss")</script>`
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		AWSComputeOptimizerAssessment: &cloud.AWSComputeOptimizerAssessment{
			Provider:         cloud.ProviderAWS,
			Status:           cloud.CoverageCompleted,
			EnrollmentReason: malicious,
			Recommendations: []cloud.AWSComputeOptimizerRecommendation{
				{
					InstanceName: &malicious,
				},
			},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)
	if strings.Contains(output, malicious) {
		t.Error("report contains unescaped AWS Compute Optimizer content")
	}
	if !strings.Contains(output, "&lt;script&gt;") {
		t.Error("expected AWS Compute Optimizer content to be HTML-escaped")
	}
}

func TestRenderHTMLIncludesAWSResourceGraph(t *testing.T) {
	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		ResourceGraph: &graph.Graph{
			Provider:  cloud.ProviderAWS,
			AccountID: "123456789012",
			Nodes: []graph.Node{
				{
					ResourceID: "i-1234567890",
					Name:       "audit-instance",
					Type:       "aws.ec2.instance",
					Provider:   cloud.ProviderAWS,
					Region:     "eu-north-1",
					State:      graph.NodeObserved,
				},
				{
					ResourceID: "subnet-123456",
					Type:       "aws.ec2.subnet",
					Provider:   cloud.ProviderAWS,
					Region:     "eu-north-1",
					State:      graph.NodeReferenced,
				},
			},
			Edges: []graph.Edge{
				{
					Source:     "aws:123456789012:eu-north-1:aws.ec2.instance:i-1234567890",
					Target:     "aws:123456789012:eu-north-1:aws.ec2.subnet:subnet-123456",
					Type:       graph.RelationshipInstanceSubnet,
					Resolution: graph.ResolutionResolved,
					Provenance: graph.Provenance{
						ResourceID: "i-1234567890",
						Property:   "subnet_id",
						Attributes: map[string]any{"subnet_id": "subnet-123456"},
					},
				},
			},
			Diagnostics: []graph.Diagnostic{
				{
					Code:     "GRAPH_TEST_WARNING",
					Severity: "warning",
					Resource: "subnet-123456",
					Message:  "Test graph diagnostic",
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
		"AWS Resource Intelligence",
		"Graph nodes",
		"Relationships",
		"Graph diagnostics",
		"i-1234567890",
		"audit-instance",
		"subnet-123456",
		"referenced_only",
		"instance_to_subnet",
		"resolved",
		"subnet_id",
		"GRAPH_TEST_WARNING",
		"Test graph diagnostic",
		"Reference-only nodes represent resources mentioned by other resources",
	}

	required = append(required,
		"aws-graph-workspace",
		"aws-graph-canvas",
		"aws-resource-graph",
		"aws-graph-edges",
		"aws-graph-nodes",
		"aws-graph-viewport",
		"aws-graph-inspector",
		`svg.setAttribute("viewBox", "0 0 " + width + " " + height);`,
		`viewport.setAttribute(`,
		`"translate(" + panX + " " + panY + ") scale(" + scale + ")"`,

		"aws-resource-graph-data",
		"data-graph-action",
		"aws-graph-filter",
		"aws-graph-type",
		"computeLayout",
		"updateIncidentEdges",
		"showNode",
		"showEdge",
		"pointermove",
		"wheel",
		"application/json",
	)

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected graph content %q", value)
		}
	}
}

func TestRenderHTMLAWSResourceGraphJSONIsSafe(t *testing.T) {
	const maliciousName = `</script><script>alert("injected")</script>`

	report := checks.Report{
		GeneratedAt: time.Now().UTC(),
		ResourceGraph: &graph.Graph{
			Provider: cloud.ProviderAWS,
			Nodes: []graph.Node{
				{
					ResourceID: "i-security-test",
					Name:       maliciousName,
					Type:       "aws.ec2.instance",
					Provider:   cloud.ProviderAWS,
					State:      graph.NodeObserved,
				},
			},
			Edges:       []graph.Edge{},
			Diagnostics: []graph.Diagnostic{},
		},
	}

	html, err := RenderHTML(report)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	output := string(html)
	const marker = `<script type="application/json" id="aws-resource-graph-data">`
	start := strings.Index(output, marker)
	if start < 0 {
		t.Fatal("embedded AWS resource graph JSON element not found")
	}

	start += len(marker)
	end := strings.Index(output[start:], "</script>")
	if end < 0 {
		t.Fatal("embedded AWS resource graph JSON closing tag not found")
	}

	payload := output[start : start+end]

	if strings.Contains(payload, `</script><script>`) {
		t.Fatal("resource name escaped the graph JSON script element")
	}

	var decoded graph.Graph
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("embedded graph JSON is invalid: %v", err)
	}

	if len(decoded.Nodes) != 1 || decoded.Nodes[0].Name != maliciousName {
		t.Fatalf("resource name did not survive JSON encoding safely: %#v", decoded.Nodes)
	}
}
