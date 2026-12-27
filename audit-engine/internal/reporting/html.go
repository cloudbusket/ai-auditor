package reporting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type riskCount struct {
	Label string
	Count int
}
type coverageSummary struct {
	Total            int
	Completed        int
	NoData           int
	Partial          int
	PermissionDenied int
	APIDisabled      int
	NotConfigured    int
	Unsupported      int
	Errors           int
}

type coverageGap struct {
	Provider string
	Category string
	Status   string
	Message  string
}

type reportData struct {
	Report                       checks.Report
	Generated                    string
	Executive                    string
	TotalFindings                int
	RiskCounts                   []riskCount
	PriorityCounts               []riskCount
	AssessmentBlocked            int
	TopFindings                  []checks.Finding
	Actions                      []string
	Findings                     []checks.Finding
	CoverageSummary              coverageSummary
	CoverageGaps                 []coverageGap
	AWSCost                      awsCostSummary
	AWSRecommendationComparisons []awsRecommendationComparison
}

type awsCostCurrencyTotal struct {
	Currency string
	Amount   float64
	Count    int
}

type awsCostSummary struct {
	RecommendationCount int
	Savings             []awsCostCurrencyTotal
	MonthlyCosts        []awsCostCurrencyTotal
}

func summarizeAWSCost(assessment *cloud.AWSCostAssessment) awsCostSummary {
	summary := awsCostSummary{}
	if assessment == nil {
		return summary
	}

	summary.RecommendationCount = len(assessment.Recommendations)
	savings := make(map[string]*awsCostCurrencyTotal)
	costs := make(map[string]*awsCostCurrencyTotal)

	add := func(target map[string]*awsCostCurrencyTotal, currency string, amount float64) {
		currency = strings.TrimSpace(currency)
		if currency == "" {
			currency = "Currency not supplied"
		}
		total := target[currency]
		if total == nil {
			total = &awsCostCurrencyTotal{Currency: currency}
			target[currency] = total
		}
		total.Amount += amount
		total.Count++
	}

	for _, recommendation := range assessment.Recommendations {
		currency := ""
		if recommendation.CurrencyCode != nil {
			currency = *recommendation.CurrencyCode
		}
		if recommendation.EstimatedMonthlySavings != nil {
			add(savings, currency, *recommendation.EstimatedMonthlySavings)
		}
		if recommendation.EstimatedMonthlyCost != nil {
			add(costs, currency, *recommendation.EstimatedMonthlyCost)
		}
	}

	toSorted := func(values map[string]*awsCostCurrencyTotal) []awsCostCurrencyTotal {
		result := make([]awsCostCurrencyTotal, 0, len(values))
		for _, value := range values {
			result = append(result, *value)
		}
		sort.Slice(result, func(i, j int) bool {
			return result[i].Currency < result[j].Currency
		})
		return result
	}

	summary.Savings = toSorted(savings)
	summary.MonthlyCosts = toSorted(costs)
	return summary
}

var reportTemplate = template.Must(template.New("audit-report").Funcs(template.FuncMap{
	"upper": strings.ToUpper,
	"formatTime": func(t time.Time) string {
		if t.IsZero() {
			return "Not available"
		}
		return t.UTC().Format("02 Jan 2006 15:04:05 UTC")
	},
	"formatFloat": func(value *float64) string {
		if value == nil {
			return "Not provided"
		}
		return fmt.Sprintf("%.2f", *value)
	},
	"score": func(s *int) string {
		if s == nil {
			return "Not scored"
		}
		return fmt.Sprintf("%d/100", *s)
	},
	"riskBand": func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "Unclassified"
		}
		return strings.ReplaceAll(strings.ToUpper(s[:1])+s[1:], "_", " ")
	},
	"priority": func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "Manual review"
		}
		return strings.ReplaceAll(strings.ToUpper(s[:1])+s[1:], "_", " ")
	},
	"evidence": func(e map[string]any) string {
		if len(e) == 0 {
			return "No evidence details recorded."
		}
		data, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return "Evidence could not be formatted."
		}
		return string(data)
	},
	"statusLabel": func(s checks.Status) string {
		return strings.ToUpper(string(s))
	},
	"moduleStatus": func(s checks.ModuleStatus) string {
		return strings.ToUpper(string(s))
	},
	"coverageStatus": func(s checks.CoverageStatus) string {
		return strings.ToUpper(strings.ReplaceAll(string(s), "_", " "))
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>CloudBusket AI Auditor — Audit Report</title>
<style>
:root{--green:#2e7d32;--green2:#4caf50;--ink:#17212b;--muted:#5b6570;--bg:#f4f7f9;--card:#fff;--border:#dce3e8;--red:#b42318;--orange:#b54708;--blue:#175cd3}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
header{background:linear-gradient(135deg,#143b24,#2e7d32);color:white;padding:38px 24px}
header .wrap,main{max-width:1120px;margin:auto}
.brand{font-size:13px;letter-spacing:.12em;text-transform:uppercase;opacity:.85}
footer a{color:var(--green);font-weight:700;text-decoration:none}
footer a:hover{text-decoration:underline}
h1{font-size:clamp(28px,4vw,42px);margin:8px 0}
header p{margin:4px 0;color:#e2f2e5}
main{padding:24px}
section,.metric{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px;margin:0 0 18px;box-shadow:0 2px 8px rgba(16,24,40,.04)}
h2{font-size:21px;margin:0 0 14px}
h3{font-size:17px;margin:14px 0 8px}
.meta,.muted{color:var(--muted)}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-bottom:18px}
.metric{margin:0;padding:16px}
.metric strong{display:block;font-size:28px}
.metric span{color:var(--muted);font-size:13px}
.pill{display:inline-block;border-radius:20px;padding:3px 10px;font-size:12px;font-weight:700;background:#eef2f6;color:#344054}
.critical,.immediate{background:#fee4e2;color:#912018}
.high,.urgent{background:#ffead5;color:#93370d}
.medium,.planned{background:#fef0c7;color:#93370d}
.low{background:#d1fadf;color:#05603a}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{text-align:left;padding:10px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;color:var(--muted);letter-spacing:.04em}
.finding{border:1px solid var(--border);border-radius:12px;padding:16px;margin:12px 0}
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.finding-head h3{margin:0;flex:1 1 260px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;border:1px solid var(--border);border-radius:8px;padding:12px;font-size:13px}
ul{padding-left:22px}
footer{text-align:center;padding:22px;color:var(--muted);font-size:13px}
@media(max-width:600px){main{padding:14px}section{padding:16px}header{padding:28px 18px}table{font-size:13px}}
@media print{body{background:white}section,.metric{box-shadow:none;break-inside:avoid}header{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
</style>
</head>
<body>
<header><div class="wrap">
<div class="brand">CloudBusket · Infrastructure Security</div>
<h1>AI Auditor — Infrastructure Audit Report</h1>
<p>Infrastructure, operational and application security assessment</p>
<p class="meta">Generated: {{.Generated}}</p>
</div></header>
<main>
<section>
<h2>Audit Overview</h2>
<table>
<tr><th>Overall status</th><td><span class="pill">{{statusLabel .Report.OverallStatus}}</span></td></tr>
<tr><th>Audit generated</th><td>{{.Generated}}</td></tr>
<tr><th>Modules recorded</th><td>{{len .Report.Modules}}</td></tr>
<tr><th>Findings</th><td>{{.TotalFindings}}</td></tr>
</table>
</section>

<div class="metrics">
<div class="metric"><strong>{{.Report.Summary.Passed}}</strong><span>Passed checks</span></div>
<div class="metric"><strong>{{.Report.Summary.Warnings}}</strong><span>Warnings</span></div>
<div class="metric"><strong>{{.Report.Summary.Critical}}</strong><span>Critical checks</span></div>
<div class="metric"><strong>{{.Report.Summary.Errors}}</strong><span>Errors</span></div>
<div class="metric"><strong>{{.TotalFindings}}</strong><span>Total findings</span></div>
</div>

<section>
<h2>Executive Summary</h2>
<p>{{.Executive}}</p>
{{if .TotalFindings}}
<p>Review the prioritized findings and address immediate or urgent items first. This report reflects the checks and evidence collected during this audit; it is not a guarantee that all risks have been identified.</p>
{{else}}
<p>No findings were recorded by the completed checks. Review audit coverage and limitations before treating this as a comprehensive assurance result.</p>
{{end}}
</section>

<section>
<h2>Risk Overview</h2>
<p><strong>How to interpret these classifications:</strong> Finding status describes the check outcome. Severity describes the seriousness of the assessed issue. Risk score, risk band, and remediation priority are separate classifications derived from severity. Therefore, a WARNING can have High or Critical severity and a corresponding risk score. WARNING is not itself a severity or risk rating.</p>
<p><strong>Scoring policy:</strong> Info = 0 (Informational / Routine), Low = 20 (Low / Routine), Medium = 40 (Moderate / Planned), High = 70 (Very High / Urgent), and Critical = 90 (Critical / Immediate). Unknown severity is unclassified and requires manual review.</p>
{{if .AssessmentBlocked}}
<div class="finding">
<h3>Assessment Blocked — {{.AssessmentBlocked}} record(s)</h3>
<p>These records represent failed or incomplete assessment or collection, not confirmed security exposures. They receive no numeric security-risk score and are excluded from security-risk ranking and remediation action generation. Resolve the collection or assessment issue and reassess before drawing a security conclusion.</p>
</div>
{{end}}
<h3>Risk bands</h3>
<table><thead><tr><th>Risk band</th><th>Findings</th></tr></thead><tbody>
{{range .RiskCounts}}<tr><td>{{.Label}}</td><td>{{.Count}}</td></tr>{{end}}
</tbody></table>
<h3>Priority distribution</h3>
<table><thead><tr><th>Priority</th><th>Findings</th></tr></thead><tbody>
{{range .PriorityCounts}}<tr><td>{{.Label}}</td><td>{{.Count}}</td></tr>{{end}}
</tbody></table>
</section>

<section>
<h2>Priority Actions</h2>
{{if .Actions}}
<ol>{{range .Actions}}<li>{{.}}</li>{{end}}</ol>
{{else}}
<p>No remediation actions were generated from findings.</p>
{{end}}
</section>

<section>
<h2>Highest-Risk Findings</h2>
{{if .TopFindings}}
{{range .TopFindings}}
<div class="finding">
<div class="finding-head"><h3>{{.ID}} — {{.Message}}</h3><span class="pill">{{.RiskPriority}}</span></div>
<p><strong>Risk:</strong> {{score .RiskScore}} · {{riskBand .RiskBand}} · Severity: {{.Severity}}</p>
<p><strong>Asset:</strong> {{if .Asset}}{{.Asset}}{{else}}Not specified{{end}}</p>
<p><strong>Recommendation:</strong> {{if .Recommendation}}{{.Recommendation}}{{else}}Review this finding and determine appropriate remediation.{{end}}</p>
</div>
{{end}}
{{else}}
<p>No findings to prioritize.</p>
{{end}}
</section>

<section>
<h2>Audit Coverage</h2>
<h3>Module execution</h3>
{{if .Report.Modules}}
<table><thead><tr><th>Module</th><th>Status</th><th>Message</th><th>Duration</th></tr></thead><tbody>
{{range .Report.Modules}}<tr><td>{{.Name}}</td><td>{{moduleStatus .Status}}</td><td>{{.Message}}</td><td>{{.DurationMs}} ms</td></tr>{{end}}
</tbody></table>
{{else}}<p>No module execution data recorded.</p>{{end}}
<h3>Coverage summary</h3>
{{if .Report.Coverage}}
<div class="metrics">
<div class="metric"><strong>{{.CoverageSummary.Total}}</strong><span>Coverage records</span></div>
<div class="metric"><strong>{{.CoverageSummary.Completed}}</strong><span>Completed</span></div>
<div class="metric"><strong>{{.CoverageSummary.NoData}}</strong><span>No data</span></div>
<div class="metric"><strong>{{.CoverageSummary.Partial}}</strong><span>Partial</span></div>
<div class="metric"><strong>{{.CoverageSummary.PermissionDenied}}</strong><span>Permission denied</span></div>
<div class="metric"><strong>{{.CoverageSummary.APIDisabled}}</strong><span>API disabled</span></div>
<div class="metric"><strong>{{.CoverageSummary.NotConfigured}}</strong><span>Not configured</span></div>
<div class="metric"><strong>{{.CoverageSummary.Unsupported}}</strong><span>Unsupported</span></div>
<div class="metric"><strong>{{.CoverageSummary.Errors}}</strong><span>Errors</span></div>
</div>
{{else}}
<p>No coverage records are available to summarize.</p>
{{end}}
<h3>Coverage details</h3>
{{if .Report.Coverage}}
<table><thead><tr><th>Provider</th><th>Category</th><th>Status</th><th>Resources</th><th>Details</th></tr></thead><tbody>
{{range .Report.Coverage}}<tr><td>{{.Provider}}</td><td>{{.Category}}</td><td>{{coverageStatus .Status}}</td><td>{{.ResourceCount}}</td><td>{{.Message}}</td></tr>{{end}}
</tbody></table>
{{else}}<p>No detailed coverage data recorded.</p>{{end}}
<h3>Coverage gaps &amp; limitations</h3>
{{if .CoverageGaps}}
<table>
<thead>
<tr><th>Provider</th><th>Category</th><th>Status</th><th>Details</th></tr>
</thead>
<tbody>
{{range .CoverageGaps}}
<tr>
<td>{{.Provider}}</td>
<td>{{.Category}}</td>
<td>{{.Status}}</td>
<td>{{.Message}}</td>
</tr>
{{end}}
</tbody>
</table>
<p class="muted">These collection gaps may limit the completeness of the assessment. Review the details and consider rerunning the audit after resolving the underlying issues.</p>
{{else if .Report.Coverage}}
<p>No collection gaps were recorded in the coverage data. This does not guarantee that every possible resource or security condition was assessed.</p>
{{else}}
<p>Coverage information was not recorded; assessment completeness cannot be determined from coverage data.</p>
{{end}}
</section>

{{if .Report.AWSCostAssessment}}
<section>
<h2>AWS Cost Optimization</h2>
<p class="muted">Recommendations and savings estimates are provided by AWS Cost Optimization Hub. Estimated monthly savings are not actual billed savings or guaranteed realized savings.</p>

<div class="metrics">
<div class="metric"><strong>{{.AWSCost.RecommendationCount}}</strong><span>Recommendations</span></div>
<div class="metric"><strong>{{.Report.AWSCostAssessment.Status}}</strong><span>Assessment status</span></div>
<div class="metric"><strong>{{if .Report.AWSCostAssessment.EnrollmentStatus}}{{.Report.AWSCostAssessment.EnrollmentStatus}}{{else}}Unknown{{end}}</strong><span>Enrollment</span></div>
</div>

{{if .Report.AWSCostAssessment.Coverage.Message}}
<p><strong>Assessment details:</strong> {{.Report.AWSCostAssessment.Coverage.Message}}</p>
{{end}}

{{if .Report.AWSCostAssessment.Recommendations}}
<h3>Estimated monthly savings by currency</h3>
{{if .AWSCost.Savings}}
<table><thead><tr><th>Currency</th><th>Estimated monthly savings</th><th>Values included</th></tr></thead><tbody>
{{range .AWSCost.Savings}}<tr><td>{{.Currency}}</td><td>{{printf "%.2f" .Amount}}</td><td>{{.Count}}</td></tr>{{end}}
</tbody></table>
{{else}}
<p>AWS did not provide estimated monthly savings values for these recommendations.</p>
{{end}}

<h3>Estimated monthly costs by currency</h3>
{{if .AWSCost.MonthlyCosts}}
<table><thead><tr><th>Currency</th><th>Estimated monthly cost</th><th>Values included</th></tr></thead><tbody>
{{range .AWSCost.MonthlyCosts}}<tr><td>{{.Currency}}</td><td>{{printf "%.2f" .Amount}}</td><td>{{.Count}}</td></tr>{{end}}
</tbody></table>
{{else}}
<p>AWS did not provide estimated monthly cost values for these recommendations.</p>
{{end}}

<h3>Recommendations</h3>
{{range .Report.AWSCostAssessment.Recommendations}}
<div class="finding">
<div class="finding-head">
<h3>{{if .ActionType}}{{.ActionType}}{{else}}Cost optimization recommendation{{end}}</h3>
<span class="pill">{{if .ImplementationEffort}}{{.ImplementationEffort}}{{else}}Effort not provided{{end}}</span>
</div>
<p><strong>Resource:</strong> {{if .ResourceID}}{{.ResourceID}}{{else if .ResourceARN}}{{.ResourceARN}}{{else}}Not provided{{end}}</p>
<p><strong>Recommendation ID:</strong> {{if .RecommendationID}}{{.RecommendationID}}{{else}}Not provided{{end}}</p>
<p><strong>Region:</strong> {{if .Region}}{{.Region}}{{else}}Not provided{{end}} · <strong>Source:</strong> {{if .Source}}{{.Source}}{{else}}Not provided{{end}}</p>
<p><strong>Current resource:</strong> {{if .CurrentResourceType}}{{.CurrentResourceType}}{{else}}Not provided{{end}}{{if .CurrentResourceSummary}} — {{.CurrentResourceSummary}}{{end}}</p>
<p><strong>Recommended resource:</strong> {{if .RecommendedResourceType}}{{.RecommendedResourceType}}{{else}}Not provided{{end}}{{if .RecommendedResourceSummary}} — {{.RecommendedResourceSummary}}{{end}}</p>
<p><strong>Estimated monthly cost:</strong> {{if .EstimatedMonthlyCost}}{{formatFloat .EstimatedMonthlyCost}}{{if .CurrencyCode}} {{.CurrencyCode}}{{else}} (currency not supplied){{end}}{{else}}Not provided{{end}}</p>
<p><strong>Estimated monthly savings:</strong> {{if .EstimatedMonthlySavings}}{{formatFloat .EstimatedMonthlySavings}}{{if .CurrencyCode}} {{.CurrencyCode}}{{else}} (currency not supplied){{end}}{{else}}Not provided{{end}}</p>
<p><strong>Estimated savings percentage:</strong> {{if .EstimatedSavingsPercentage}}{{formatFloat .EstimatedSavingsPercentage}}%{{else}}Not provided{{end}}</p>
<p><strong>Lookback period:</strong> {{if .RecommendationLookbackPeriodDays}}{{.RecommendationLookbackPeriodDays}} days{{else}}Not provided{{end}}</p>
<p><strong>Last refreshed:</strong> {{if .LastRefreshTimestamp}}{{formatTime .LastRefreshTimestamp}}{{else}}Not provided{{end}}</p>
<p><strong>Restart needed:</strong> {{if .RestartNeeded}}{{.RestartNeeded}}{{else}}Not provided{{end}} · <strong>Rollback possible:</strong> {{if .RollbackPossible}}{{.RollbackPossible}}{{else}}Not provided{{end}}</p>
</div>
{{end}}
{{else}}
<p>No recommendations were returned by Cost Optimization Hub. This does not establish that the account has zero potential savings.</p>
{{end}}
</section>
{{end}}


{{if .Report.AWSComputeOptimizerAssessment}}
<section>
<h2>AWS Compute Optimizer — EC2</h2>
<p class="muted">Recommendations are based on AWS Compute Optimizer analysis. Savings estimates are indicative, not guaranteed. Recommendation options are alternatives; their savings must not be added together. Utilization values show the statistic reported by AWS.</p>

<div class="metrics">
<div class="metric"><strong>{{len .Report.AWSComputeOptimizerAssessment.Recommendations}}</strong><span>EC2 recommendations</span></div>
<div class="metric"><strong>{{.Report.AWSComputeOptimizerAssessment.Status}}</strong><span>Assessment status</span></div>
<div class="metric"><strong>{{if .Report.AWSComputeOptimizerAssessment.EnrollmentStatus}}{{.Report.AWSComputeOptimizerAssessment.EnrollmentStatus}}{{else}}Unknown{{end}}</strong><span>Enrollment</span></div>
</div>

<p><strong>Account:</strong> {{if .Report.AWSComputeOptimizerAssessment.AccountID}}{{.Report.AWSComputeOptimizerAssessment.AccountID}}{{else}}Not provided{{end}} · <strong>Region:</strong> {{if .Report.AWSComputeOptimizerAssessment.Region}}{{.Report.AWSComputeOptimizerAssessment.Region}}{{else}}Not provided{{end}}</p>

{{if .Report.AWSComputeOptimizerAssessment.EnrollmentReason}}
<p><strong>Enrollment details:</strong> {{.Report.AWSComputeOptimizerAssessment.EnrollmentReason}}</p>
{{end}}
{{if .Report.AWSComputeOptimizerAssessment.Coverage.Message}}
<p><strong>Assessment details:</strong> {{.Report.AWSComputeOptimizerAssessment.Coverage.Message}}</p>
{{end}}

{{if .Report.AWSComputeOptimizerAssessment.Recommendations}}
<h3>EC2 instance recommendations</h3>
{{range .Report.AWSComputeOptimizerAssessment.Recommendations}}
<div class="finding">
<div class="finding-head">
<h3>{{if .InstanceName}}{{.InstanceName}}{{else if .InstanceARN}}{{.InstanceARN}}{{else}}EC2 instance recommendation{{end}}</h3>
<span class="pill">{{if .Finding}}{{.Finding}}{{else}}Finding not provided{{end}}</span>
</div>
<p><strong>Instance ARN:</strong> {{if .InstanceARN}}{{.InstanceARN}}{{else}}Not provided{{end}}</p>
<p><strong>Current instance type:</strong> {{if .CurrentInstanceType}}{{.CurrentInstanceType}}{{else}}Not provided{{end}} · <strong>State:</strong> {{if .InstanceState}}{{.InstanceState}}{{else}}Not provided{{end}}</p>
<p><strong>Current performance risk:</strong> {{if .CurrentPerformanceRisk}}{{.CurrentPerformanceRisk}}{{else}}Not provided{{end}} · <strong>Lookback period:</strong> {{if .LookBackPeriodInDays}}{{.LookBackPeriodInDays}} days{{else}}Not provided{{end}}</p>
<p><strong>Last refreshed:</strong> {{if .LastRefreshTimestamp}}{{formatTime .LastRefreshTimestamp}}{{else}}Not provided{{end}}</p>

{{if .FindingReasonCodes}}
<p><strong>Finding reasons:</strong> {{range $i, $v := .FindingReasonCodes}}{{if $i}}, {{end}}{{$v}}{{end}}</p>
{{end}}
{{if .InferredWorkloadTypes}}
<p><strong>Inferred workloads:</strong> {{range $i, $v := .InferredWorkloadTypes}}{{if $i}}, {{end}}{{$v}}{{end}}</p>
{{end}}

{{if .UtilizationMetrics}}
<h3>Current utilization metrics</h3>
<table><thead><tr><th>Metric</th><th>Statistic</th><th>Value</th></tr></thead><tbody>
{{range .UtilizationMetrics}}
<tr><td>{{.Name}}</td><td>{{if .Statistic}}{{.Statistic}}{{else}}Not provided{{end}}</td><td>{{printf "%.2f" .Value}}</td></tr>
{{end}}
</tbody></table>
{{end}}

<h3>Ranked recommendation options</h3>
{{if .RecommendationOptions}}
{{range .RecommendationOptions}}
<div class="finding">
<p><strong>Rank:</strong> {{.Rank}} · <strong>Recommended instance type:</strong> {{if .InstanceType}}{{.InstanceType}}{{else}}Not provided{{end}}</p>
<p><strong>Migration effort:</strong> {{if .MigrationEffort}}{{.MigrationEffort}}{{else}}Not provided{{end}} · <strong>Performance risk:</strong> {{printf "%.2f" .PerformanceRisk}}</p>
{{if .SavingsOpportunity}}
<p><strong>Estimated monthly savings:</strong> {{printf "%.2f" .SavingsOpportunity.EstimatedMonthlySavings}} {{if .SavingsOpportunity.Currency}}{{.SavingsOpportunity.Currency}}{{else}}(currency not supplied){{end}} · <strong>Savings opportunity:</strong> {{printf "%.2f%%" .SavingsOpportunity.SavingsOpportunityPercent}}</p>
{{else}}
<p><strong>Estimated monthly savings:</strong> Not provided by AWS.</p>
{{end}}
{{if .SavingsAfterDiscounts}}
<p><strong>Estimated monthly savings after discounts:</strong> {{printf "%.2f" .SavingsAfterDiscounts.EstimatedMonthlySavings}} {{if .SavingsAfterDiscounts.Currency}}{{.SavingsAfterDiscounts.Currency}}{{else}}(currency not supplied){{end}} · <strong>Savings opportunity after discounts:</strong> {{printf "%.2f%%" .SavingsAfterDiscounts.SavingsOpportunityPercent}}</p>
{{else}}
<p><strong>Estimated monthly savings after discounts:</strong> Not provided by AWS.</p>
{{end}}
{{if .ProjectedUtilizationMetrics}}
<h3>Projected utilization metrics</h3>
<table><thead><tr><th>Metric</th><th>Statistic</th><th>Value</th></tr></thead><tbody>
{{range .ProjectedUtilizationMetrics}}
<tr><td>{{.Name}}</td><td>{{if .Statistic}}{{.Statistic}}{{else}}Not provided{{end}}</td><td>{{printf "%.2f" .Value}}</td></tr>
{{end}}
</tbody></table>
{{end}}
</div>
{{end}}
{{else}}
<p>No recommendation options were returned for this instance.</p>
{{end}}
</div>
{{end}}
{{else}}
<p>No EC2 recommendations were returned by AWS Compute Optimizer. This does not establish that the account has no optimization opportunities.</p>
{{end}}

{{if .Report.AWSComputeOptimizerAssessment.Errors}}
<h3>Resource-level errors</h3>
<table><thead><tr><th>Code</th><th>Resource</th><th>Message</th></tr></thead><tbody>
{{range .Report.AWSComputeOptimizerAssessment.Errors}}
<tr>
<td>{{if .Code}}{{.Code}}{{else}}Not provided{{end}}</td>
<td>{{if .Identifier}}{{.Identifier}}{{else}}Not provided{{end}}</td>
<td>{{if .Message}}{{.Message}}{{else}}Not provided{{end}}</td>
</tr>
{{end}}
</tbody></table>
{{end}}
</section>
{{end}}

{{if .AWSRecommendationComparisons}}
<section>
<h2>Recommendation Source Comparison</h2>
<p>Cost Optimization Hub and Compute Optimizer are independent AWS services. Their recommendations and savings estimates may use different analysis inputs, discount assumptions, and refresh times. This comparison preserves each source's reported values; it does not combine savings or designate either service as authoritative.</p>
<table>
<thead>
<tr>
<th>EC2 instance</th>
<th>Current type</th>
<th>Cost Optimization Hub recommendation</th>
<th>Compute Optimizer rank-1 recommendation</th>
<th>Comparison</th>
</tr>
</thead>
<tbody>
{{range .AWSRecommendationComparisons}}
<tr>
<td>{{.InstanceID}}</td>
<td>{{.CurrentType}}</td>
<td>{{.CostRecommendedType}}</td>
<td>{{.OptimizerRecommendedType}}</td>
<td>{{.Result}}</td>
</tr>
{{end}}
</tbody>
</table>
<h3>Source-specific savings and refresh data</h3>
<table>
<thead>
<tr>
<th>EC2 instance</th>
<th>Cost Optimization Hub monthly savings</th>
<th>Cost Optimization Hub savings percentage</th>
<th>Cost Optimization Hub refresh</th>
<th>Compute Optimizer monthly savings (before discounts)</th>
<th>Compute Optimizer savings percentage</th>
<th>Compute Optimizer monthly savings (after discounts)</th>
<th>Compute Optimizer refresh</th>
</tr>
</thead>
<tbody>
{{range .AWSRecommendationComparisons}}
<tr>
<td>{{.InstanceID}}</td>
<td>{{.CostSavings}}</td>
<td>{{.CostSavingsPercent}}</td>
<td>{{.CostRefresh}}</td>
<td>{{.OptimizerSavings}}</td>
<td>{{.OptimizerSavingsPercent}}</td>
<td>{{.OptimizerSavingsAfter}}</td>
<td>{{.OptimizerRefresh}}</td>
</tr>
{{end}}
</tbody>
</table>
<p><strong>Decision guidance:</strong> Investigate source disagreements before changing instance types. Validate workload utilization, compatibility, migration effort, availability requirements, and current pricing. Reassess after any approved change.</p>
</section>
{{end}}

<section>
<h2>Detailed Findings</h2>
{{if .Findings}}
{{range .Findings}}
<div class="finding">
<div class="finding-head"><h3>{{.ID}} — {{.Message}}</h3>
{{if eq (statusLabel .Status) "ERROR"}}
<span class="pill">Assessment Blocked</span>
{{else}}
<span class="pill">{{.Severity}}</span><span class="pill">{{priority .RiskPriority}}</span>
{{end}}
</div>
<p><strong>Category:</strong> {{.Category}} · <strong>Status:</strong> {{.Status}}</p>
{{if eq (statusLabel .Status) "ERROR"}}
<p><strong>Assessment blocked:</strong> Collection or assessment failed. This is not a confirmed security exposure. Resolve the issue and reassess before drawing a security conclusion.</p>
{{end}}
<p><strong>Asset:</strong> {{if .Asset}}{{.Asset}}{{else}}Not specified{{end}}</p>
<p><strong>Risk score:</strong> {{score .RiskScore}} · <strong>Risk band:</strong> {{riskBand .RiskBand}}</p>
{{if .Description}}<h3>Description</h3><p>{{.Description}}</p>{{end}}
{{if .Explanation}}
<h3>Why this matters</h3><p>{{.Explanation.WhyItMatters}}</p>
<h3>Technical explanation</h3><p>{{.Explanation.TechnicalExplanation}}</p>
<h3>Business impact</h3><p>{{.Explanation.BusinessImpact}}</p>
<p><strong>Impact confidence:</strong> {{.Explanation.ImpactConfidence}}</p>
<h3>Remediation rationale</h3><p>{{.Explanation.RemediationRationale}}</p>
{{end}}
{{if .Evidence}}<h3>Evidence</h3><pre>{{evidence .Evidence}}</pre>{{end}}
{{if .Recommendation}}<h3>Recommended action</h3><p>{{.Recommendation}}</p>{{end}}
</div>
{{end}}
{{else}}
<p>No findings were recorded.</p>
{{end}}
</section>

<section>
<h2>Report Limitations</h2>
<ul>
<li>Assessment scope is limited to modules and resources available to the Auditor during execution.</li>
<li>Skipped modules, unavailable services, insufficient permissions, unsupported checks, and partial coverage may leave gaps.</li>
<li>Findings should be validated by the responsible infrastructure or security team before changes are applied.</li>
<li>This report is an assessment aid, not a certification or guarantee of security.</li>
</ul>
</section>
<footer>
<strong>CloudBusket AI Auditor</strong> ·
<a href="https://cloudbusket.com" target="_blank" rel="noopener noreferrer">cloudbusket.com</a>
<p>Infrastructure Security &amp; Cloud Operations</p>
Keep this report confidential and share it only with authorized recipients.
<p>Generated by CloudBusket AI Auditor · {{.Generated}}</p>
</footer>
</main>
</body>
</html>`))

// RenderHTML generates a self-contained HTML audit report.
func RenderHTML(report checks.Report) ([]byte, error) {
	report.Findings = append([]checks.Finding(nil), report.Findings...)
	report.Modules = append([]checks.ModuleResult(nil), report.Modules...)
	report.Coverage = append([]checks.Coverage(nil), report.Coverage...)
	report.Normalize()
	coverageStats, coverageGaps := summarizeCoverage(report.Coverage)

	data := reportData{
		Report:            report,
		Generated:         report.GeneratedAt.UTC().Format("02 Jan 2006 15:04:05 UTC"),
		TotalFindings:     len(report.Findings),
		RiskCounts:        countRiskBands(report.Findings),
		PriorityCounts:    countPriorities(report.Findings),
		AssessmentBlocked: countAssessmentBlocked(report.Findings),
		TopFindings:       topFindings(report.Findings, 5),
		Actions:           priorityActions(report.Findings, 5),
		Findings:          report.Findings,
		CoverageSummary:   coverageStats,
		CoverageGaps:      coverageGaps,
		AWSCost:           summarizeAWSCost(report.AWSCostAssessment),
		AWSRecommendationComparisons: compareAWSRecommendations(
			report.AWSCostAssessment,
			report.AWSComputeOptimizerAssessment,
		),
	}

	data.Executive = executiveSummary(report)

	var output bytes.Buffer
	if err := reportTemplate.Execute(&output, data); err != nil {
		return nil, fmt.Errorf("render HTML report: %w", err)
	}

	return output.Bytes(), nil
}
func summarizeCoverage(records []checks.Coverage) (coverageSummary, []coverageGap) {
	summary := coverageSummary{Total: len(records)}
	gaps := make([]coverageGap, 0)

	// Preserve the original record counts, even when related limitations
	// are grouped into one explanatory gap below.
	for _, record := range records {
		switch record.Status {
		case checks.CoverageCompleted:
			summary.Completed++
		case checks.CoverageNoData:
			summary.NoData++
		case checks.CoveragePartial:
			summary.Partial++
		case checks.CoveragePermissionDenied:
			summary.PermissionDenied++
		case checks.CoverageAPIDisabled:
			summary.APIDisabled++
		case checks.CoverageNotConfigured:
			summary.NotConfigured++
		case checks.CoverageUnsupported:
			summary.Unsupported++
		case checks.CoverageError:
			summary.Errors++
		default:
			summary.Errors++
		}
	}

	// Only group the two dependent AWS Organizations limitations when
	// both records explicitly identify the standalone-account condition.
	metadataIndex, accountsIndex := -1, -1
	metadataCount, accountsCount := 0, 0

	for i, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Provider), "AWS") ||
			record.Status != checks.CoverageNotConfigured {
			continue
		}

		switch strings.TrimSpace(record.Category) {
		case "organizations_metadata":
			metadataCount++
			metadataIndex = i
		case "organization_accounts":
			accountsCount++
			accountsIndex = i
		}
	}

	groupOrganizations := metadataCount == 1 &&
		accountsCount == 1 &&
		metadataIndex >= 0 &&
		accountsIndex >= 0 &&
		strings.Contains(records[metadataIndex].Message, "AWSOrganizationsNotInUseException") &&
		strings.Contains(records[accountsIndex].Message, "AWS Organizations is not enabled for this account") &&
		strings.Contains(records[accountsIndex].Message, "account enumeration is unavailable")

	for i, record := range records {
		if groupOrganizations && i == accountsIndex {
			continue
		}

		if groupOrganizations && i == metadataIndex {
			gaps = append(gaps, coverageGap{
				Provider: record.Provider,
				Category: "organizations_metadata / organization_accounts",
				Status:   displayLabel(string(checks.CoverageNotConfigured)),
				Message: strings.TrimSpace(record.Message) + "; " +
					strings.TrimSpace(records[accountsIndex].Message),
			})
			continue
		}

		switch record.Status {
		case checks.CoveragePartial,
			checks.CoveragePermissionDenied,
			checks.CoverageAPIDisabled,
			checks.CoverageNotConfigured,
			checks.CoverageUnsupported,
			checks.CoverageError:

			message := strings.TrimSpace(record.Message)
			if message == "" {
				message = coverageStatusExplanation(record.Status)
			}

			gaps = append(gaps, coverageGap{
				Provider: record.Provider,
				Category: record.Category,
				Status:   displayLabel(string(record.Status)),
				Message:  message,
			})
		}
	}

	return summary, gaps
}
func coverageStatusExplanation(status checks.CoverageStatus) string {
	switch status {
	case checks.CoveragePartial:
		return "Collection was partially completed; some assessment data may be missing."
	case checks.CoveragePermissionDenied:
		return "Required permissions were insufficient to collect this data."
	case checks.CoverageAPIDisabled:
		return "The required provider API or service is disabled."
	case checks.CoverageNotConfigured:
		return "Required configuration or discovery information was unavailable."
	case checks.CoverageUnsupported:
		return "This assessment category is not supported."
	case checks.CoverageError:
		return "Collection encountered an error."
	default:
		return "Assessment coverage requires review."
	}
}

func countAssessmentBlocked(findings []checks.Finding) int {
	count := 0
	for _, finding := range findings {
		if finding.Status == checks.StatusError {
			count++
		}
	}
	return count
}

func countRiskBands(findings []checks.Finding) []riskCount {
	order := []string{"assessment_blocked", "critical", "very_high", "moderate", "low", "informational", "unclassified"}
	counts := make(map[string]int)

	for _, finding := range findings {
		band := strings.ToLower(strings.TrimSpace(finding.RiskBand))
		if finding.Status == checks.StatusError {
			band = "assessment_blocked"
		}
		if band == "" {
			band = "unclassified"
		}
		counts[band]++
	}

	result := make([]riskCount, 0, len(order))
	for _, band := range order {
		result = append(result, riskCount{
			Label: displayLabel(band),
			Count: counts[band],
		})
		delete(counts, band)
	}

	remaining := make([]string, 0, len(counts))
	for band := range counts {
		remaining = append(remaining, band)
	}
	sort.Strings(remaining)
	for _, band := range remaining {
		result = append(result, riskCount{
			Label: displayLabel(band),
			Count: counts[band],
		})
	}
	return result
}

func countPriorities(findings []checks.Finding) []riskCount {
	order := []string{"assessment_blocked", "immediate", "urgent", "planned", "routine", "manual_review"}
	counts := make(map[string]int)

	for _, finding := range findings {
		priority := strings.ToLower(strings.TrimSpace(finding.RiskPriority))
		if finding.Status == checks.StatusError {
			priority = "assessment_blocked"
		}
		if priority == "" {
			priority = "manual_review"
		}
		counts[priority]++
	}

	result := make([]riskCount, 0, len(order))
	for _, priority := range order {
		result = append(result, riskCount{
			Label: displayLabel(priority),
			Count: counts[priority],
		})
		delete(counts, priority)
	}
	remaining := make([]string, 0, len(counts))
	for priority := range counts {
		remaining = append(remaining, priority)
	}
	sort.Strings(remaining)
	for _, priority := range remaining {
		result = append(result, riskCount{
			Label: displayLabel(priority),
			Count: counts[priority],
		})
	}
	return result
}

func topFindings(findings []checks.Finding, limit int) []checks.Finding {
	result := make([]checks.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Status == checks.StatusError {
			continue
		}
		result = append(result, finding)
	}
	sort.SliceStable(result, func(i, j int) bool {
		left, right := result[i].RiskScore, result[j].RiskScore
		if left == nil && right != nil {
			return false
		}
		if left != nil && right == nil {
			return true
		}
		if left != nil && right != nil && *left != *right {
			return *left > *right
		}
		leftSeverity := severityRank(result[i].Severity)
		rightSeverity := severityRank(result[j].Severity)
		if leftSeverity != rightSeverity {
			return leftSeverity < rightSeverity
		}
		return result[i].ID < result[j].ID
	})
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result
}

func priorityActions(findings []checks.Finding, limit int) []string {
	sorted := topFindings(findings, 0)
	seen := make(map[string]bool)
	actions := make([]string, 0, limit)

	for _, finding := range sorted {
		action := strings.TrimSpace(finding.Recommendation)
		if action == "" {
			continue
		}
		key := strings.ToLower(action)
		if seen[key] {
			continue
		}
		seen[key] = true
		actions = append(actions, action)
		if limit > 0 && len(actions) >= limit {
			break
		}
	}
	return actions
}

func executiveSummary(report checks.Report) string {
	total := len(report.Findings)
	if total == 0 {
		return fmt.Sprintf(
			"The audit completed with overall status %s and recorded no findings. Review the coverage section to confirm the intended systems and checks were assessed.",
			strings.ToUpper(string(report.OverallStatus)),
		)
	}

	critical, high, medium, low := 0, 0, 0, 0
	for _, finding := range report.Findings {
		if finding.Status == checks.StatusError {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
		case "critical":
			critical++
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		}
	}

	blocked := countAssessmentBlocked(report.Findings)
	assessed := total - blocked
	summary := fmt.Sprintf(
		"The audit completed with overall status %s and recorded %d finding(s) from assessed checks: %d critical, %d high, %d medium, and %d low.",
		strings.ToUpper(string(report.OverallStatus)),
		assessed,
		critical,
		high,
		medium,
		low,
	)
	if blocked > 0 {
		summary += fmt.Sprintf(" It also recorded %d assessment-blocked record(s), which indicate collection or assessment failures and are not confirmed security exposures.", blocked)
	}
	summary += " Review the highest-priority findings first, then validate the recommended actions against your operational requirements."
	return summary
}

func displayLabel(value string) string {
	value = strings.ReplaceAll(value, "_", " ")
	words := strings.Fields(value)
	for i, word := range words {
		if word == "" {
			continue
		}
		words[i] = strings.ToUpper(word[:1]) + word[1:]
	}
	return strings.Join(words, " ")
}

func severityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info", "informational":
		return 4
	default:
		return 5
	}
}
