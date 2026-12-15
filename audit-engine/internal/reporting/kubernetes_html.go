package reporting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

type kubernetesReportData struct {
	Report    checks.Report
	Inventory *k8sinventory.Inventory
	Resources []string
}

var kubernetesReportTemplate = template.Must(template.New("kubernetes-report").Funcs(template.FuncMap{
	"upper": strings.ToUpper,
	"replaceUnderscore": func(value string) string {
		return strings.ReplaceAll(value, "_", " ")
	},
	"formatTime": func(value time.Time) string {
		if value.IsZero() {
			return "Not available"
		}
		return value.UTC().Format("02 Jan 2006 15:04:05 UTC")
	},
	"cpu": func(value int64, configured bool) string {
		if !configured {
			return "Not configured"
		}
		return fmt.Sprintf("%.3f cores", float64(value)/1000)
	},
	"memory": func(value int64, configured bool) string {
		if !configured {
			return "Not configured"
		}
		return fmt.Sprintf("%.2f GiB", float64(value)/(1024*1024*1024))
	},
	"collection": func(inv *k8sinventory.Inventory, resource string) k8sinventory.CollectionResult {
		if inv == nil {
			return k8sinventory.CollectionResult{Status: "unknown"}
		}
		result, ok := inv.CollectionStatus[resource]
		if !ok {
			return k8sinventory.CollectionResult{Status: "unknown"}
		}
		return result
	},
	"containerKind": func(container k8sinventory.ContainerResource) string {
		if !container.Init {
			return "Regular"
		}
		if container.Restartable {
			return "Restartable init"
		}
		return "Init"
	},
	"evidence": func(value map[string]any) string {
		if len(value) == 0 {
			return "No evidence recorded"
		}
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return "Evidence could not be formatted"
		}
		return string(encoded)
	},
	"riskScore": func(value *int) string {
		if value == nil {
			return "Not scored"
		}
		return fmt.Sprintf("%d/100", *value)
	},
	"riskBand": func(value string) string {
		if strings.TrimSpace(value) == "" {
			return "Unclassified"
		}
		return strings.ReplaceAll(strings.ToUpper(value[:1])+value[1:], "_", " ")
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudBusket Kubernetes Audit Report</title>
<style>
:root{color-scheme:light;--green:#2e7d32;--green2:#4caf50;--ink:#1f2937;--muted:#64748b;--line:#e2e8f0;--bg:#f5f7f6}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 Arial,Helvetica,sans-serif}
header{background:linear-gradient(120deg,#1b5e20,#4caf50);color:#fff;padding:28px max(24px,calc((100% - 1180px)/2))}
header .brand{font-weight:700;font-size:14px;letter-spacing:.3px}
header h1{font-size:27px;margin:12px 0 4px}
header p{margin:0;opacity:.9}
main{max-width:1180px;margin:24px auto;padding:0 20px 40px}
section{background:#fff;border:1px solid var(--line);border-radius:10px;padding:20px;margin:16px 0;box-shadow:0 2px 8px #0f172a08}
h2{font-size:19px;margin:0 0 14px}
h3{font-size:15px;margin:18px 0 8px}
.muted,.subtle{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.metric{border:1px solid var(--line);border-radius:8px;padding:13px}
.metric .label{color:var(--muted);font-size:12px}
.metric .value{font-size:20px;font-weight:700;margin-top:4px;overflow-wrap:anywhere}
.pill{display:inline-block;border-radius:20px;padding:3px 9px;background:#eef2f7;font-size:11px;font-weight:700}
.pass,.success{background:#e8f5e9;color:#1b5e20}
.warning,.failed{background:#fff3e0;color:#9a5800}
.critical,.error{background:#ffebee;color:#b71c1c}
.not_attempted,.unknown{background:#eef2f7;color:#475569}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f8fafc;color:#475569;font-size:11px;text-transform:uppercase;letter-spacing:.3px}
td{overflow-wrap:anywhere}
.table-wrap{overflow-x:auto}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;border:1px solid var(--line);padding:10px;border-radius:6px;font-size:12px}
.finding{border:1px solid var(--line);border-left:4px solid #94a3b8;border-radius:7px;padding:14px;margin:12px 0}
.finding.warning{border-left-color:#ed9b25}
.finding.critical,.finding.error{border-left-color:#d32f2f}
.finding.pass{border-left-color:#4caf50}
.finding h3{margin:0 0 7px}
.notice{padding:12px 14px;border-radius:7px;background:#fff8e1;color:#795500}
footer{text-align:center;color:var(--muted);font-size:12px;padding:20px}
@media print{body{background:#fff}section{box-shadow:none;break-inside:avoid}header{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
</style>
</head>
<body>
<header>
  <div class="brand">CloudBusket · Infrastructure Security</div>
  <h1>Kubernetes Security & Resource Audit</h1>
  <p>Read-only cluster inventory and health assessment</p>
</header>
<main>
<section>
  <h2>Cluster Overview</h2>
  {{if .Inventory}}
  <div class="grid">
    <div class="metric"><div class="label">Configuration</div><div class="value">{{if .Inventory.Configured}}Configured{{else}}Not configured{{end}}</div></div>
    <div class="metric"><div class="label">Connection</div><div class="value">{{if .Inventory.Connected}}Connected{{else}}Not connected{{end}}</div></div>
    <div class="metric"><div class="label">Kubernetes version</div><div class="value">{{if .Inventory.ServerVersion}}{{.Inventory.ServerVersion}}{{else}}Not available{{end}}</div></div>
    <div class="metric"><div class="label">Platform version</div><div class="value">{{if .Inventory.PlatformVersion}}{{.Inventory.PlatformVersion}}{{else}}Not available{{end}}</div></div>
  </div>
  <p><strong>Context:</strong> {{if .Inventory.Context}}{{.Inventory.Context}}{{else}}Not available{{end}}</p>
  <p><strong>Collected:</strong> {{formatTime .Inventory.CollectedAt}}</p>
  {{if .Inventory.Error}}<p class="notice">Connection detail: {{.Inventory.Error}}</p>{{end}}
  {{else}}
  <p class="notice">Kubernetes inventory was not returned by the collector.</p>
  {{end}}
  <p><strong>Audit status:</strong> <span class="pill {{.Report.OverallStatus}}">{{upper (printf "%s" .Report.OverallStatus)}}</span></p>
  <div class="grid">
    <div class="metric"><div class="label">Passed checks</div><div class="value">{{.Report.Summary.Passed}}</div></div>
    <div class="metric"><div class="label">Warnings</div><div class="value">{{.Report.Summary.Warnings}}</div></div>
    <div class="metric"><div class="label">Critical</div><div class="value">{{.Report.Summary.Critical}}</div></div>
    <div class="metric"><div class="label">Errors</div><div class="value">{{.Report.Summary.Errors}}</div></div>
  </div>
</section>

<section>
  <h2>Collection Status</h2>
  <p class="muted">Status is shown separately for each Kubernetes resource collector. Missing status entries are treated as unknown.</p>
  <div class="table-wrap"><table>
    <thead><tr><th>Resource</th><th>Status</th><th>Detail</th></tr></thead>
    <tbody>
    {{range .Resources}}
      {{$result := collection $.Inventory .}}
      <tr><td>{{.}}</td><td><span class="pill {{$result.Status}}">{{upper (replaceUnderscore $result.Status)}}</span></td><td>{{$result.Error}}</td></tr>
    {{end}}
    </tbody>
  </table></div>
  {{if and .Inventory .Inventory.CollectionErrors}}
  <h3>Collection errors</h3>
  <ul>{{range .Inventory.CollectionErrors}}<li>{{.}}</li>{{end}}</ul>
  {{end}}
</section>

<section>
  <h2>Node Inventory</h2>
  {{if and .Inventory .Inventory.Nodes}}
  <div class="table-wrap"><table>
    <thead><tr><th>Node</th><th>Ready</th><th>Schedulable</th><th>Kubelet</th><th>CPU capacity</th><th>CPU allocatable</th><th>Memory capacity</th><th>Memory allocatable</th></tr></thead>
    <tbody>{{range .Inventory.Nodes}}
      <tr>
        <td>{{.Name}}</td>
        <td>{{if .Ready}}Ready{{else}}{{.Status}}{{end}}</td>
        <td>{{if .Unschedulable}}No{{else}}Yes{{end}}</td>
        <td>{{if .KubeletVersion}}{{.KubeletVersion}}{{else}}Not available{{end}}</td>
        <td>{{cpu .Capacity.CPUMilli .Capacity.CPUSet}}</td>
        <td>{{cpu .Allocatable.CPUMilli .Allocatable.CPUSet}}</td>
        <td>{{memory .Capacity.MemoryBytes .Capacity.MemorySet}}</td>
        <td>{{memory .Allocatable.MemoryBytes .Allocatable.MemorySet}}</td>
      </tr>
    {{end}}</tbody>
  </table></div>
  {{else}}<p class="muted">No node inventory was collected.</p>{{end}}
</section>

<section>
  <h2>Pod Inventory</h2>
  {{if and .Inventory .Inventory.Pods}}
  <div class="table-wrap"><table>
    <thead><tr><th>Namespace</th><th>Pod</th><th>Phase</th><th>Node</th><th>Ready containers</th><th>Total containers</th><th>Restarts</th></tr></thead>
    <tbody>{{range .Inventory.Pods}}
      <tr><td>{{.Namespace}}</td><td>{{.Name}}</td><td>{{.Phase}}</td><td>{{if .NodeName}}{{.NodeName}}{{else}}Unassigned{{end}}</td><td>{{.ReadyContainers}}</td><td>{{.TotalContainers}}</td><td>{{.RestartCount}}</td></tr>
    {{end}}</tbody>
  </table></div>
  {{else}}<p class="muted">No pod inventory was collected.</p>{{end}}
</section>

<section>
  <h2>Deployment Inventory</h2>
  {{if and .Inventory .Inventory.Deployments}}
  <div class="table-wrap"><table>
    <thead><tr><th>Namespace</th><th>Deployment</th><th>Desired</th><th>Ready</th><th>Available</th></tr></thead>
    <tbody>{{range .Inventory.Deployments}}
      <tr><td>{{.Namespace}}</td><td>{{.Name}}</td><td>{{.Replicas}}</td><td>{{.ReadyReplicas}}</td><td>{{.AvailableReplicas}}</td></tr>
    {{end}}</tbody>
  </table></div>
  {{else}}<p class="muted">No deployment inventory was collected.</p>{{end}}
</section>

<section>
  <h2>Container Resource Configuration</h2>
  <p class="muted">Requests and limits are configured resource values. They are not measured runtime utilization.</p>
  {{if .Inventory}}
  <div class="table-wrap"><table>
    <thead><tr><th>Namespace</th><th>Pod</th><th>Container</th><th>Kind</th><th>CPU request</th><th>CPU limit</th><th>Memory request</th><th>Memory limit</th></tr></thead>
    <tbody>
    {{range .Inventory.Pods}}
      {{$namespace := .Namespace}}{{$pod := .Name}}
      {{range .Containers}}
      <tr>
        <td>{{$namespace}}</td><td>{{$pod}}</td><td>{{.Name}}</td><td>{{containerKind .}}</td>
        <td>{{cpu .Resources.CPURequestMilli .Resources.CPURequestSet}}</td>
        <td>{{cpu .Resources.CPULimitMilli .Resources.CPULimitSet}}</td>
        <td>{{memory .Resources.MemoryRequestBytes .Resources.MemoryRequestSet}}</td>
        <td>{{memory .Resources.MemoryLimitBytes .Resources.MemoryLimitSet}}</td>
      </tr>
      {{end}}
    {{end}}
    </tbody>
  </table></div>
  {{end}}
  <p class="notice">Live Kubernetes CPU and memory utilization is not collected in this report. Metrics API integration is pending; unavailable utilization is not represented as zero.</p>
</section>

<section>
  <h2>Other Collected Resources</h2>
  {{if .Inventory}}
  <div class="grid">
    <div class="metric"><div class="label">Namespaces</div><div class="value">{{len .Inventory.Namespaces}}</div></div>
    <div class="metric"><div class="label">Services</div><div class="value">{{len .Inventory.Services}}</div></div>
    <div class="metric"><div class="label">Persistent volumes</div><div class="value">{{len .Inventory.PersistentVolumes}}</div></div>
    <div class="metric"><div class="label">Storage classes</div><div class="value">{{len .Inventory.StorageClasses}}</div></div>
  </div>
  {{end}}
</section>

<section>
  <h2>Kubernetes Audit Findings</h2>
  {{if .Report.Findings}}
    {{range .Report.Findings}}
    <article class="finding {{.Status}}">
      <h3>{{.ID}} — {{.Message}}</h3>
      <p><span class="pill">{{upper (printf "%s" .Status)}}</span>
      <span class="pill">{{upper .Severity}}</span>
      <span class="pill">Risk: {{riskScore .RiskScore}}</span>
      <span class="pill">{{riskBand .RiskBand}}</span></p>
      <p><strong>Asset:</strong> {{if .Asset}}{{.Asset}}{{else}}Not specified{{end}}</p>
      {{if .Description}}<p>{{.Description}}</p>{{end}}
      {{if .Explanation}}
        {{if .Explanation.BusinessImpact}}<p><strong>Business impact:</strong> {{.Explanation.BusinessImpact}}</p>{{end}}
        {{if .Explanation.WhyItMatters}}<p><strong>Why it matters:</strong> {{.Explanation.WhyItMatters}}</p>{{end}}
      {{end}}
      {{if .Evidence}}<h3>Evidence</h3><pre>{{evidence .Evidence}}</pre>{{end}}
      {{if .Recommendation}}<p><strong>Recommendation:</strong> {{.Recommendation}}</p>{{end}}
    </article>
    {{end}}
  {{else}}
    <p>No findings were recorded.</p>
  {{end}}
</section>
<footer>
  <strong>CloudBusket AI Auditor</strong> ·
  <a href="https://cloudbusket.com" target="_blank" rel="noopener noreferrer">cloudbusket.com</a>
  <p>Infrastructure Security &amp; Cloud Operations</p>
  Keep this report confidential and share it only with authorized recipients.
  <p>Generated by CloudBusket AI Auditor · {{formatTime .Report.GeneratedAt}}</p>
</footer>
</main>
</body>
</html>`))

// RenderKubernetesHTML renders a standalone Kubernetes inventory and audit report.
func RenderKubernetesHTML(report checks.Report, inv *k8sinventory.Inventory) ([]byte, error) {
	report.Normalize()

	data := kubernetesReportData{
		Report:    report,
		Inventory: inv,
		Resources: []string{
			"nodes",
			"namespaces",
			"pods",
			"deployments",
			"services",
			"persistent_volumes",
			"storage_classes",
		},
	}

	var output bytes.Buffer
	if err := kubernetesReportTemplate.Execute(&output, data); err != nil {
		return nil, fmt.Errorf("render Kubernetes HTML report: %w", err)
	}
	return output.Bytes(), nil
}
