package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func TestRenderKubernetesHTMLUnconfiguredInventory(t *testing.T) {
	report := checks.NewReport()
	report.Add(checks.Finding{
		ID:       "K8S001",
		Category: "Kubernetes",
		Status:   checks.StatusPass,
		Severity: "info",
		Message:  "Kubernetes is not configured; Kubernetes checks were skipped.",
	})

	inv := &k8sinventory.Inventory{
		Configured: false,
		Connected:  false,
		CollectionStatus: map[string]k8sinventory.CollectionResult{
			"nodes":              {Status: k8sinventory.CollectionNotAttempted},
			"namespaces":         {Status: k8sinventory.CollectionNotAttempted},
			"pods":               {Status: k8sinventory.CollectionNotAttempted},
			"deployments":        {Status: k8sinventory.CollectionNotAttempted},
			"services":           {Status: k8sinventory.CollectionNotAttempted},
			"persistent_volumes": {Status: k8sinventory.CollectionNotAttempted},
			"storage_classes":    {Status: k8sinventory.CollectionNotAttempted},
		},
	}

	html, err := RenderKubernetesHTML(report, inv)
	if err != nil {
		t.Fatalf("RenderKubernetesHTML() error = %v", err)
	}

	output := string(html)
	required := []string{
		"Kubernetes Security & Resource Audit",
		"Not configured",
		"Not connected",
		"K8S001",
		"Passed checks",
		"NOT ATTEMPTED",
		"persistent_volumes",
		"storage_classes",
		"No node inventory was collected.",
		"No pod inventory was collected.",
		"Live Kubernetes CPU and memory utilization is not collected",
		"Metrics API integration is pending",
	}

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected content %q", value)
		}
	}
}

func TestRenderKubernetesHTMLIncludesClusterResources(t *testing.T) {
	report := checks.NewReport()
	report.Add(checks.Finding{
		ID:             "K8S100",
		Category:       "Kubernetes",
		Asset:          "payments/api",
		Status:         checks.StatusWarning,
		Severity:       "medium",
		Message:        "Container resource limit is not configured",
		Description:    "The container has no CPU limit.",
		Recommendation: "Review and configure an appropriate CPU limit.",
		RiskBand:       "moderate",
		Evidence: map[string]any{
			"container": "api",
			"reason":    "missing CPU limit",
		},
	})

	inv := &k8sinventory.Inventory{
		Configured:      true,
		Connected:       true,
		Context:         "test-context",
		ServerVersion:   "v1.32.1",
		PlatformVersion: "test-platform",
		CollectedAt:     time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		Nodes: []k8sinventory.Node{
			{
				Name:           "worker-1",
				Status:         "Ready",
				KubeletVersion: "v1.32.1",
				Ready:          true,
				Capacity: k8sinventory.NodeResources{
					CPUMilli:    4000,
					CPUSet:      true,
					MemoryBytes: 8 * 1024 * 1024 * 1024,
					MemorySet:   true,
				},
				Allocatable: k8sinventory.NodeResources{
					CPUMilli:    3500,
					CPUSet:      true,
					MemoryBytes: 7 * 1024 * 1024 * 1024,
					MemorySet:   true,
				},
			},
		},
		Namespaces: []k8sinventory.Namespace{
			{Name: "payments", Status: "Active"},
		},
		Pods: []k8sinventory.Pod{
			{
				Name:            "api-abc123",
				Namespace:       "payments",
				Phase:           "Running",
				NodeName:        "worker-1",
				ReadyContainers: 1,
				TotalContainers: 1,
				RestartCount:    2,
				Containers: []k8sinventory.ContainerResource{
					{
						Name: "api",
						Resources: k8sinventory.ResourceValues{
							CPURequestMilli:    250,
							CPURequestSet:      true,
							CPULimitMilli:      0,
							CPULimitSet:        true,
							MemoryRequestBytes: 256 * 1024 * 1024,
							MemoryRequestSet:   true,
							MemoryLimitBytes:   512 * 1024 * 1024,
							MemoryLimitSet:     true,
						},
					},
					{
						Name:        "init-setup",
						Init:        true,
						Restartable: false,
						Resources: k8sinventory.ResourceValues{
							CPURequestMilli: 100,
							CPURequestSet:   true,
						},
					},
					{
						Name:        "sidecar-init",
						Init:        true,
						Restartable: true,
					},
				},
			},
		},
		Deployments: []k8sinventory.Deployment{
			{
				Name:              "payments-api",
				Namespace:         "payments",
				Replicas:          3,
				ReadyReplicas:     2,
				AvailableReplicas: 2,
			},
		},
		Services: []k8sinventory.Service{
			{Name: "payments-api", Namespace: "payments", Type: "ClusterIP"},
		},
		PersistentVolumes: []k8sinventory.PersistentVolume{
			{Name: "payments-data", Capacity: "10Gi", Phase: "Bound"},
		},
		StorageClasses: []k8sinventory.StorageClass{
			{Name: "Storage classes", Provisioner: "kubernetes.io/gce-pd"},
		},
		CollectionStatus: map[string]k8sinventory.CollectionResult{
			"nodes":              {Status: k8sinventory.CollectionSuccess},
			"namespaces":         {Status: k8sinventory.CollectionSuccess},
			"pods":               {Status: k8sinventory.CollectionSuccess},
			"deployments":        {Status: k8sinventory.CollectionSuccess},
			"services":           {Status: k8sinventory.CollectionSuccess},
			"persistent_volumes": {Status: k8sinventory.CollectionSuccess},
			"storage_classes":    {Status: k8sinventory.CollectionSuccess},
		},
	}

	html, err := RenderKubernetesHTML(report, inv)
	if err != nil {
		t.Fatalf("RenderKubernetesHTML() error = %v", err)
	}

	output := string(html)
	required := []string{
		"test-context",
		"v1.32.1",
		"worker-1",
		"4.000 cores",
		"3.500 cores",
		"8.00 GiB",
		"7.00 GiB",
		"api-abc123",
		"payments",
		"Running",
		"payments-api",
		"Persistent volumes",
		"Storage classes",
		"0.250 cores",
		"0.000 cores",
		"0.100 cores",
		"0.50 GiB",
		"Regular",
		"Init",
		"Restartable init",
		"Container resource limit is not configured",
		"Review and configure an appropriate CPU limit.",
		"Risk:",
		"Moderate",
		"Namespaces",
		"Persistent volumes",
	}

	for _, value := range required {
		if !strings.Contains(output, value) {
			t.Errorf("HTML report missing expected content %q", value)
		}
	}

	if strings.Contains(output, "0.00 GiB") {
		t.Error("unexpected zero memory value: no zero memory quantity was configured")
	}
}

func TestRenderKubernetesHTMLEscapesUntrustedContent(t *testing.T) {
	report := checks.NewReport()
	report.Add(checks.Finding{
		ID:       "K8S-XSS",
		Category: "Kubernetes",
		Status:   checks.StatusWarning,
		Severity: "medium",
		Message:  `<script>alert("finding")</script>`,
		Evidence: map[string]any{
			"input": `<script>alert("evidence")</script>`,
		},
	})

	inv := &k8sinventory.Inventory{
		Configured: true,
		Connected:  true,
		Nodes: []k8sinventory.Node{
			{Name: `<img src=x onerror=alert(1)>`, Status: "Ready", Ready: true},
		},
		Pods: []k8sinventory.Pod{
			{
				Name:      `<script>alert("pod")</script>`,
				Namespace: "default",
				Phase:     "Running",
				Containers: []k8sinventory.ContainerResource{
					{Name: `<img src=x onerror=alert(2)>`},
				},
			},
		},
	}

	html, err := RenderKubernetesHTML(report, inv)
	if err != nil {
		t.Fatalf("RenderKubernetesHTML() error = %v", err)
	}

	output := string(html)
	untrusted := []string{
		`<script>alert("finding")</script>`,
		`<script>alert("evidence")</script>`,
		`<script>alert("pod")</script>`,
		`<img src=x onerror=alert(1)>`,
		`<img src=x onerror=alert(2)>`,
	}

	for _, value := range untrusted {
		if strings.Contains(output, value) {
			t.Errorf("HTML report contains unescaped untrusted content %q", value)
		}
	}
}

func TestRenderKubernetesHTMLTreatsMissingCollectionStatusAsUnknown(t *testing.T) {
	report := checks.NewReport()
	inv := &k8sinventory.Inventory{
		CollectionStatus: map[string]k8sinventory.CollectionResult{
			"nodes": {Status: k8sinventory.CollectionSuccess},
		},
	}

	html, err := RenderKubernetesHTML(report, inv)
	if err != nil {
		t.Fatalf("RenderKubernetesHTML() error = %v", err)
	}

	output := string(html)
	if !strings.Contains(output, "unknown") {
		t.Error("expected missing collection statuses to be displayed as unknown")
	}
}

func TestRenderKubernetesHTMLDisplaysAllCollectionStatuses(t *testing.T) {
	report := checks.NewReport()
	inv := &k8sinventory.Inventory{
		CollectionStatus: map[string]k8sinventory.CollectionResult{
			"nodes":              {Status: k8sinventory.CollectionSuccess},
			"namespaces":         {Status: k8sinventory.CollectionSuccess},
			"service_accounts":   {Status: k8sinventory.CollectionFailed, Error: "simulated ServiceAccount API failure"},
			"pods":               {Status: k8sinventory.CollectionSuccess},
			"deployments":        {Status: k8sinventory.CollectionSuccess},
			"services":           {Status: k8sinventory.CollectionSuccess},
			"persistent_volumes": {Status: k8sinventory.CollectionSuccess},
			"storage_classes":    {Status: k8sinventory.CollectionSuccess},
			"roles":              {Status: k8sinventory.CollectionNotAttempted},
			"cluster_roles":      {Status: k8sinventory.CollectionSuccess},
			"role_bindings":      {Status: k8sinventory.CollectionSuccess},
			// cluster_role_bindings intentionally has no status entry.
		},
	}

	html, err := RenderKubernetesHTML(report, inv)
	if err != nil {
		t.Fatalf("RenderKubernetesHTML() error = %v", err)
	}

	output := string(html)
	expectedResources := []string{
		"nodes",
		"namespaces",
		"service_accounts",
		"pods",
		"deployments",
		"services",
		"persistent_volumes",
		"storage_classes",
		"roles",
		"cluster_roles",
		"role_bindings",
		"cluster_role_bindings",
	}

	for _, resource := range expectedResources {
		if !strings.Contains(output, resource) {
			t.Errorf("HTML report missing collection resource %q", resource)
		}
	}

	for _, expected := range []string{
		"SUCCESS",
		"FAILED",
		"NOT ATTEMPTED",
		"unknown",
		"simulated ServiceAccount API failure",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("HTML report missing collection status detail %q", expected)
		}
	}
}
