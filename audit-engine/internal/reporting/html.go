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
	"graphJSON": func(value any) template.JS {
		data, err := json.Marshal(value)
		if err != nil {
			return template.JS("null")
		}
		return template.JS(data)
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

.aws-graph-workspace{margin:22px 0 28px;border:1px solid var(--border);border-radius:12px;padding:14px;background:#f8fafc}
.aws-graph-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:9px;margin-bottom:12px}
.aws-graph-toolbar button{border:1px solid #cbd5e1;border-radius:7px;background:white;padding:7px 12px;color:#17212b;cursor:pointer;font:inherit}
.aws-graph-toolbar button:hover{background:#eaf1f8}
.aws-graph-toolbar input,.aws-graph-toolbar select{border:1px solid #cbd5e1;border-radius:7px;padding:8px;max-width:220px;min-width:130px;background:white}
.aws-graph-toolbar label{font-size:13px;font-weight:600;color:var(--muted)}
.aws-graph-legend{display:flex;flex-wrap:wrap;gap:18px;align-items:center;margin:10px 0 14px;font-size:12px;color:var(--muted)}
.graph-dot{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:5px;vertical-align:middle}
.graph-dot.observed{background:#2563eb}
.graph-dot.referenced{background:#fff;border:2px dashed #64748b}
.graph-line{display:inline-block;width:24px;border-top:3px solid #64748b;margin-right:5px;vertical-align:middle}
.graph-line.unresolved{border-top-style:dashed;border-color:#d97706}
.graph-line.ambiguous{border-top-style:dotted;border-color:#dc2626}
.aws-graph-layout{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:12px;align-items:stretch}
.aws-graph-canvas{position:relative;min-width:0;min-height:560px;height:70vh;max-height:850px;overflow:hidden;background-color:#fff;background-image:radial-gradient(#dbe3ec 1px,transparent 1px);background-size:20px 20px;border:1px solid var(--border);border-radius:9px}
#aws-resource-graph{width:100%;height:100%;display:block;touch-action:none;user-select:none}
#aws-graph-empty{position:absolute;inset:0;display:grid;place-items:center;color:var(--muted)}
#aws-graph-empty[hidden]{display:none}
.aws-graph-inspector{min-width:0;max-height:70vh;overflow:auto;padding:14px;background:#fff;border:1px solid var(--border);border-radius:9px;overflow-wrap:anywhere}
.aws-graph-inspector h3{margin:0 0 10px}
.aws-graph-inspector pre{max-height:260px;overflow:auto}
.aws-graph-inspector .graph-detail{font-size:13px;margin:8px 0}
.aws-graph-inspector .graph-detail strong{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.aws-graph-node{cursor:grab}
.aws-graph-node:active{cursor:grabbing}
.aws-graph-node rect{stroke-width:2}
.aws-graph-node.observed rect{fill:#eff6ff;stroke:#2563eb}
.aws-graph-node.referenced rect{fill:#f8fafc;stroke:#64748b;stroke-dasharray:5 3}
.aws-graph-node.selected rect{stroke:#d97706;stroke-width:4}
.aws-graph-node text{font-family:system-ui,sans-serif;pointer-events:none;fill:#17212b}
.aws-graph-node .node-title{font-size:13px;font-weight:700}
.aws-graph-node .node-subtitle{font-size:10px;fill:#5b6570}
.aws-graph-edge{fill:none;stroke:#64748b;stroke-width:2;opacity:.8;marker-end:url(#aws-graph-arrow);cursor:pointer}
.aws-graph-edge.unresolved{stroke:#d97706;stroke-dasharray:8 5}
.aws-graph-edge.ambiguous{stroke:#dc2626;stroke-dasharray:2 5}
.aws-graph-edge.selected{stroke-width:4;opacity:1}
.aws-graph-edge-label{font-size:10px;fill:#475569;pointer-events:none}
.aws-graph-hidden{display:none!important}
@media(max-width:850px){.aws-graph-layout{grid-template-columns:1fr}.aws-graph-canvas{height:60vh;min-height:420px}.aws-graph-inspector{max-height:360px}}
@media print{.aws-graph-toolbar{display:none}.aws-graph-canvas{height:480px;max-height:none}.aws-graph-layout{grid-template-columns:1fr}.aws-graph-inspector{max-height:none}}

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

{{if .Report.ResourceGraph}}
<section>
<h2>AWS Resource Intelligence</h2>
<p class="muted">Resource relationships are derived from collected AWS inventory and retain their source provenance. Reference-only nodes represent resources mentioned by other resources; they are not independently discovered resources.</p>

<div class="metrics">
<div class="metric"><strong>{{len .Report.ResourceGraph.Nodes}}</strong><span>Graph nodes</span></div>
<div class="metric"><strong>{{len .Report.ResourceGraph.Edges}}</strong><span>Relationships</span></div>
<div class="metric"><strong>{{len .Report.ResourceGraph.Diagnostics}}</strong><span>Graph diagnostics</span></div>
</div>

<p><strong>Provider:</strong> {{.Report.ResourceGraph.Provider}}
{{if .Report.ResourceGraph.AccountID}} · <strong>Account:</strong> {{.Report.ResourceGraph.AccountID}}{{end}}</p>


<div class="aws-graph-workspace">
  <div class="aws-graph-toolbar">
    <button type="button" data-graph-action="fit">Fit graph</button>
    <button type="button" data-graph-action="zoom-in">+</button>
    <button type="button" data-graph-action="zoom-out">−</button>
    <button type="button" data-graph-action="reset">Reset</button>
    <label for="aws-graph-filter">Filter resources</label>
    <input id="aws-graph-filter" type="search" placeholder="Search resource ID or name">
    <label for="aws-graph-type">Resource type</label>
    <select id="aws-graph-type">
      <option value="">All resource types</option>
    </select>
  </div>

  <div class="aws-graph-legend">
    <span><i class="graph-dot observed"></i> Observed</span>
    <span><i class="graph-dot referenced"></i> Referenced only</span>
    <span><i class="graph-line resolved"></i> Resolved</span>
    <span><i class="graph-line unresolved"></i> Unresolved</span>
    <span><i class="graph-line ambiguous"></i> Ambiguous</span>
  </div>

  <div class="aws-graph-layout">
    <div class="aws-graph-canvas" id="aws-graph-canvas">
      <svg id="aws-resource-graph" viewBox="0 0 1200 760"
           role="img" aria-label="Interactive AWS resource relationship graph">
        <defs>
          <marker id="aws-graph-arrow" markerWidth="10" markerHeight="10"
                  refX="8" refY="3" orient="auto" markerUnits="strokeWidth">
            <path d="M0,0 L0,6 L9,3 z" fill="#64748b"></path>
          </marker>
        </defs>
        <g id="aws-graph-viewport">
          <g id="aws-graph-edges"></g>
          <g id="aws-graph-nodes"></g>
        </g>
      </svg>
      <div id="aws-graph-empty" hidden>No graph resources are available.</div>
    </div>

    <aside class="aws-graph-inspector" id="aws-graph-inspector" aria-live="polite">
      <h3>Resource inspection</h3>
      <p class="muted">Select a resource node or relationship to inspect its evidence and properties.</p>
    </aside>
  </div>
  <p class="muted" id="aws-graph-status" role="status">Preparing resource graph…</p>
</div>

<script type="application/json" id="aws-resource-graph-data">{{graphJSON .Report.ResourceGraph}}</script>

<h3>Resource nodes</h3>
{{if .Report.ResourceGraph.Nodes}}
<table>
<thead><tr><th>Resource ID</th><th>Name</th><th>Type</th><th>Region</th><th>Graph state</th></tr></thead>
<tbody>
{{range .Report.ResourceGraph.Nodes}}
<tr>
<td>{{.ResourceID}}</td>
<td>{{if .Name}}{{.Name}}{{else}}Not supplied{{end}}</td>
<td>{{.Type}}</td>
<td>{{if .Region}}{{.Region}}{{else}}Not supplied{{end}}</td>
<td>{{.State}}</td>
</tr>
{{end}}
</tbody>
</table>
{{else}}
<p>No resource nodes were constructed.</p>
{{end}}

<h3>Resource relationships</h3>
{{if .Report.ResourceGraph.Edges}}
<table>
<thead><tr><th>Source node</th><th>Relationship</th><th>Target node</th><th>Resolution</th><th>Provenance</th></tr></thead>
<tbody>
{{range .Report.ResourceGraph.Edges}}
<tr>
<td>{{.Source}}</td>
<td>{{.Type}}</td>
<td>{{.Target}}</td>
<td>{{.Resolution}}</td>
<td><strong>Resource:</strong> {{.Provenance.ResourceID}}<br><strong>Property:</strong> {{.Provenance.Property}}
{{if .Provenance.Attributes}}<pre>{{evidence .Provenance.Attributes}}</pre>{{end}}</td>
</tr>
{{end}}
</tbody>
</table>
{{else}}
<p>No resource relationships could be established.</p>
{{end}}

<h3>Graph diagnostics</h3>
{{if .Report.ResourceGraph.Diagnostics}}
<table>
<thead><tr><th>Code</th><th>Severity</th><th>Resource</th><th>Details</th></tr></thead>
<tbody>
{{range .Report.ResourceGraph.Diagnostics}}
<tr>
<td>{{.Code}}</td>
<td>{{.Severity}}</td>
<td>{{if .Resource}}{{.Resource}}{{else}}Not specified{{end}}</td>
<td>{{.Message}}</td>
</tr>
{{end}}
</tbody>
</table>
{{else}}
<p>No graph diagnostics were recorded. This does not independently establish that all possible relationships were discovered.</p>
{{end}}
</section>
{{end}}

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

<script>
(function () {
  "use strict";

  const dataElement = document.getElementById("aws-resource-graph-data");
  const svg = document.getElementById("aws-resource-graph");
  const viewport = document.getElementById("aws-graph-viewport");
  if (!dataElement || !svg || !viewport) return;

  const ns = "http://www.w3.org/2000/svg";
  const graph = JSON.parse(dataElement.textContent || "{}");
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph.edges) ? graph.edges : [];

  const edgeLayer = document.getElementById("aws-graph-edges");
  const nodeLayer = document.getElementById("aws-graph-nodes");
  const inspector = document.getElementById("aws-graph-inspector");
  const status = document.getElementById("aws-graph-status");
  const empty = document.getElementById("aws-graph-empty");
  const search = document.getElementById("aws-graph-filter");
  const typeFilter = document.getElementById("aws-graph-type");

  const nodeMap = new Map();
  const positions = new Map();
  const nodeElements = new Map();
  const edgeElements = new Map();
  const edgeLabels = new Map();

  let selectedNode = null;
  let selectedEdge = null;
  let scale = 1;
  let panX = 0;
  let panY = 0;
  let draggingNode = null;
  let panning = false;
  let pointerStart = null;
  let layoutWidth = 1200;
  let layoutHeight = 760;

  function svgElement(name, attrs) {
    const el = document.createElementNS(ns, name);
    Object.entries(attrs || {}).forEach(([key, value]) => {
      el.setAttribute(key, String(value));
    });
    return el;
  }

  function setStatus(message) {
    status.textContent = message;
  }

  function detail(label, value) {
    const wrapper = document.createElement("div");
    wrapper.className = "graph-detail";

    const heading = document.createElement("strong");
    heading.textContent = label;

    const content = document.createElement("div");
    content.textContent = value == null || value === "" ? "Not supplied" :
      (typeof value === "string" ? value : JSON.stringify(value, null, 2));

    wrapper.append(heading, content);
    inspector.appendChild(wrapper);
  }

  function detailJSON(label, value) {
    const wrapper = document.createElement("div");
    wrapper.className = "graph-detail";

    const heading = document.createElement("strong");
    heading.textContent = label;

    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(value == null ? {} : value, null, 2);

    wrapper.append(heading, pre);
    inspector.appendChild(wrapper);
  }

  function showNode(node) {
    selectedNode = node.id;
    selectedEdge = null;
    updateSelection();

    inspector.replaceChildren();

    const heading = document.createElement("h3");
    heading.textContent = "Resource inspection";
    inspector.appendChild(heading);

    detail("Resource ID", node.resource_id);
    detail("Name", node.name);
    detail("Type", node.type);
    detail("Provider", node.provider);
    detail("Account", node.account_id);
    detail("Region", node.region);
    detail("Graph state", node.state);
    detailJSON("Resource properties", node.properties);

    const related = edges.filter(edge =>
      edge.source === node.id || edge.target === node.id
    );

    detail("Connected relationships", related.length);

    related.forEach(edge => {
      const button = document.createElement("button");
      button.type = "button";
      button.style.cssText =
        "display:block;width:100%;text-align:left;margin:5px 0;padding:8px;border:1px solid #dce3e8;border-radius:7px;background:#fff;cursor:pointer";
      button.textContent = edge.type + " · " + edge.resolution;
      button.addEventListener("click", () => showEdge(edge));
      inspector.appendChild(button);
    });
  }

  function showEdge(edge) {
    selectedEdge = edge.id;
    selectedNode = null;
    updateSelection();

    inspector.replaceChildren();

    const heading = document.createElement("h3");
    heading.textContent = "Relationship inspection";
    inspector.appendChild(heading);

    detail("Relationship", edge.type);
    detail("Source node", edge.source);
    detail("Target node", edge.target);
    detail("Resolution", edge.resolution);
    detail("Evidence resource", edge.provenance && edge.provenance.resource_id);
    detail("Evidence property", edge.provenance && edge.provenance.property);
    detailJSON("Provenance attributes",
      edge.provenance && edge.provenance.attributes);
  }

  function updateSelection() {
    nodeElements.forEach((el, id) => {
      el.classList.toggle("selected", id === selectedNode);
    });

    edgeElements.forEach((el, id) => {
      el.classList.toggle("selected", id === selectedEdge);
    });
  }

  function getVisible(node) {
    const query = search.value.trim().toLowerCase();
    const type = typeFilter.value;

    const matchesType = !type || node.type === type;
    const matchesSearch = !query ||
      String(node.resource_id || "").toLowerCase().includes(query) ||
      String(node.name || "").toLowerCase().includes(query) ||
      String(node.type || "").toLowerCase().includes(query);

    return matchesType && matchesSearch;
  }

  function edgeClass(edge) {
    if (edge.resolution === "ambiguous") return "ambiguous";
    if (edge.resolution === "unresolved") return "unresolved";
    return "resolved";
  }

  function computeLayout() {
    const ranks = new Map();
    const incoming = new Map();

    nodes.forEach(node => {
      ranks.set(node.id, 0);
      incoming.set(node.id, 0);
    });

    edges.forEach(edge => {
      if (nodeMap.has(edge.source) && nodeMap.has(edge.target)) {
        incoming.set(edge.target, (incoming.get(edge.target) || 0) + 1);
      }
    });

    const queue = nodes
      .filter(node => (incoming.get(node.id) || 0) === 0)
      .map(node => node.id);

    const visited = new Set();

    while (queue.length) {
      const source = queue.shift();
      if (visited.has(source)) continue;
      visited.add(source);

      edges.filter(edge => edge.source === source).forEach(edge => {
        if (!nodeMap.has(edge.target)) return;

        ranks.set(edge.target, Math.max(
          ranks.get(edge.target) || 0,
          (ranks.get(source) || 0) + 1
        ));

        incoming.set(edge.target, incoming.get(edge.target) - 1);

        if (incoming.get(edge.target) === 0) {
          queue.push(edge.target);
        }
      });
    }

    const groups = new Map();

    nodes.forEach(node => {
      const rank = ranks.get(node.id) || 0;
      if (!groups.has(rank)) groups.set(rank, []);
      groups.get(rank).push(node);
    });

    const rankNumbers = Array.from(groups.keys()).sort((a, b) => a - b);
    const maxRows = Math.max(1, ...rankNumbers.map(rank => groups.get(rank).length));

    layoutWidth = Math.max(1200, rankNumbers.length * 300 + 180);
    layoutHeight = Math.max(760, maxRows * 135 + 150);

    rankNumbers.forEach((rank, column) => {
      const group = groups.get(rank).slice().sort((a, b) =>
        String(a.resource_id).localeCompare(String(b.resource_id))
      );

      const spacing = 135;
      const startY = (layoutHeight - (group.length - 1) * spacing) / 2;

      group.forEach((node, index) => {
        positions.set(node.id, {
          x: 80 + column * 300,
          y: startY + index * spacing
        });
      });
    });

    svg.setAttribute("viewBox", "0 0 " + layoutWidth + " " + layoutHeight);
    fitGraph();
  }

  function fitGraph() {
    const rect = svg.getBoundingClientRect();
    const width = Math.max(1, rect.width);
    const height = Math.max(1, rect.height);

    const padding = 45;
    const sx = (width - padding * 2) / layoutWidth;
    const sy = (height - padding * 2) / layoutHeight;

    scale = Math.min(sx, sy, 1.2);
    panX = (width - layoutWidth * scale) / 2;
    panY = (height - layoutHeight * scale) / 2;

    applyView();
  }

  function applyView() {
    const rect = svg.getBoundingClientRect();
    const width = Math.max(1, rect.width);
    const height = Math.max(1, rect.height);

    if (!Number.isFinite(scale) || scale <= 0) {
      scale = 1;
    }

    if (!Number.isFinite(panX)) panX = 0;
    if (!Number.isFinite(panY)) panY = 0;

    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    viewport.setAttribute(
      "transform",
      "translate(" + panX + " " + panY + ") scale(" + scale + ")"
    );
  }

  function drawEdge(edge) {
    const source = positions.get(edge.source);
    const target = positions.get(edge.target);
    if (!source || !target) return;

    const x1 = source.x + 210;
    const y1 = source.y + 36;
    const x2 = target.x;
    const y2 = target.y + 36;
    const middle = (x1 + x2) / 2;

    const path = svgElement("path", {
      d: "M " + x1 + " " + y1 + " C " + middle + " " + y1 +
         ", " + middle + " " + y2 + ", " + x2 + " " + y2,
      class: "aws-graph-edge " + edgeClass(edge),
      "data-edge-id": edge.id
    });

    path.addEventListener("click", event => {
      event.stopPropagation();
      showEdge(edge);
    });

    edgeLayer.appendChild(path);
    edgeElements.set(edge.id, path);

    const label = svgElement("text", {
      x: middle,
      y: (y1 + y2) / 2 - 5,
      class: "aws-graph-edge-label",
      "text-anchor": "middle"
    });
    label.textContent = edge.type;
    edgeLayer.appendChild(label);
    edgeLabels.set(edge.id, label);
  }

  function updateIncidentEdges(nodeID) {
    edges.forEach(edge => {
      if (edge.source !== nodeID && edge.target !== nodeID) return;

      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      const path = edgeElements.get(edge.id);
      const label = edgeLabels.get(edge.id);
      if (!source || !target || !path) return;

      const x1 = source.x + 210;
      const y1 = source.y + 36;
      const x2 = target.x;
      const y2 = target.y + 36;
      const middle = (x1 + x2) / 2;

      path.setAttribute(
        "d",
        "M " + x1 + " " + y1 + " C " + middle + " " + y1 +
        ", " + middle + " " + y2 + ", " + x2 + " " + y2
      );

      if (label) {
        label.setAttribute("x", middle);
        label.setAttribute("y", (y1 + y2) / 2 - 5);
      }
    });
  }

  function drawNode(node) {
    const pos = positions.get(node.id);
    if (!pos) return;

    const group = svgElement("g", {
      class: "aws-graph-node " +
        (node.state === "observed" ? "observed" : "referenced"),
      transform: "translate(" + pos.x + " " + pos.y + ")",
      tabindex: "0",
      role: "button",
      "aria-label": (node.name || node.resource_id) + " " + node.type
    });

    const rect = svgElement("rect", {
      x: 0, y: 0, width: 210, height: 72, rx: 9
    });

    const title = svgElement("text", {
      x: 12, y: 23, class: "node-title"
    });
    title.textContent = String(node.name || node.resource_id || "Unnamed resource")
      .slice(0, 27);

    const subtitle = svgElement("text", {
      x: 12, y: 42, class: "node-subtitle"
    });
    subtitle.textContent = String(node.type || "").slice(0, 34);

    const state = svgElement("text", {
      x: 12, y: 59, class: "node-subtitle"
    });
    state.textContent = node.state === "observed" ? "OBSERVED" : "REFERENCED ONLY";

    group.append(rect, title, subtitle, state);

    group.addEventListener("click", event => {
      if (!draggingNode) {
        event.stopPropagation();
        showNode(node);
      }
    });

    group.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        showNode(node);
      }
    });

    group.addEventListener("pointerdown", event => {
      if (event.button !== 0) return;
      event.stopPropagation();
      draggingNode = node.id;
      group.setPointerCapture(event.pointerId);
    });

    group.addEventListener("pointermove", event => {
      if (draggingNode !== node.id) return;

      const point = svg.createSVGPoint();
      point.x = event.clientX;
      point.y = event.clientY;

      const matrix = svg.getScreenCTM();
      if (!matrix) return;

      const local = point.matrixTransform(matrix.inverse());
      positions.set(node.id, {
        x: local.x - 105,
        y: local.y - 36
      });

      group.setAttribute(
        "transform",
        "translate(" + (local.x - 105) + " " + (local.y - 36) + ")"
      );
      updateIncidentEdges(node.id);
    });

    group.addEventListener("pointerup", () => {
      draggingNode = null;
    });

    group.addEventListener("pointercancel", () => {
      draggingNode = null;
    });

    nodeLayer.appendChild(group);
    nodeElements.set(node.id, group);
  }

  function render() {
    edgeLayer.replaceChildren();
    nodeLayer.replaceChildren();
    nodeElements.clear();
    edgeElements.clear();
    edgeLabels.clear();

    const visible = new Set(
      nodes.filter(getVisible).map(node => node.id)
    );

    edges.forEach(edge => {
      if (visible.has(edge.source) && visible.has(edge.target)) {
        drawEdge(edge);
      }
    });

    nodes.forEach(node => {
      if (visible.has(node.id)) drawNode(node);
    });

    updateSelection();
    empty.hidden = visible.size !== 0;

    setStatus(
      visible.size + " of " + nodes.length + " resources shown · " +
      edges.filter(edge => visible.has(edge.source) &&
        visible.has(edge.target)).length + " relationships shown"
    );
  }

  nodes.forEach(node => {
    if (node && node.id) nodeMap.set(node.id, node);
  });

  const types = Array.from(new Set(nodes.map(node => node.type).filter(Boolean)))
    .sort();

  types.forEach(type => {
    const option = document.createElement("option");
    option.value = type;
    option.textContent = type;
    typeFilter.appendChild(option);
  });

  search.addEventListener("input", render);
  typeFilter.addEventListener("change", render);

  document.querySelectorAll("[data-graph-action]").forEach(button => {
    button.addEventListener("click", () => {
      switch (button.dataset.graphAction) {
        case "fit":
        case "reset":
          fitGraph();
          break;
        case "zoom-in":
          scale = Math.min(scale * 1.2, 4);
          applyView();
          break;
        case "zoom-out":
          scale = Math.max(scale / 1.2, 0.15);
          applyView();
          break;
      }
    });
  });

  svg.addEventListener("pointerdown", event => {
    if (event.target.closest(".aws-graph-node") ||
        event.target.closest(".aws-graph-edge")) return;

    panning = true;
    pointerStart = {
      x: event.clientX,
      y: event.clientY,
      panX: panX,
      panY: panY
    };
    svg.setPointerCapture(event.pointerId);
  });

  svg.addEventListener("pointermove", event => {
    if (!panning || !pointerStart) return;

    panX = pointerStart.panX + event.clientX - pointerStart.x;
    panY = pointerStart.panY + event.clientY - pointerStart.y;
    applyView();
  });

  function stopPan() {
    panning = false;
    pointerStart = null;
  }

  svg.addEventListener("pointerup", stopPan);
  svg.addEventListener("pointercancel", stopPan);

  svg.addEventListener("wheel", event => {
    event.preventDefault();
    const factor = event.deltaY < 0 ? 1.12 : 0.89;
    scale = Math.max(0.15, Math.min(4, scale * factor));
    applyView();
  }, { passive: false });

  if (nodes.length === 0) {
    empty.hidden = false;
    setStatus("No AWS resource nodes were collected.");
    return;
  }

  computeLayout();
  render();

  window.addEventListener("resize", () => fitGraph());
})();
</script>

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
