package checks

import (
	"reflect"
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func kubernetesTestInventory() *inventory.Inventory {
	return &inventory.Inventory{
		Kubernetes: &k8sinventory.Inventory{
			Configured: true,
			Connected:  true,
			Context:    "test-context",
		},
	}
}

func findKubernetesFinding(t *testing.T, r Report, id string) Finding {
	t.Helper()

	for _, finding := range r.Findings {
		if finding.ID == id {
			return finding
		}
	}

	t.Fatalf("finding %s not found", id)
	return Finding{}
}

func TestCheckKubernetesNotConfigured(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Configured = false
	inv.Kubernetes.Connected = false

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S001")
	if f.Status != StatusPass {
		t.Errorf("expected pass for unconfigured Kubernetes, got %q", f.Status)
	}
	if f.Severity != "info" {
		t.Errorf("expected info severity, got %q", f.Severity)
	}
}

func TestCheckKubernetesAPIUnreachable(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Connected = false
	inv.Kubernetes.Error = "connection refused"

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S001")
	if f.Status != StatusWarning {
		t.Errorf("expected warning for unreachable API, got %q", f.Status)
	}
	if f.Evidence["error"] != "connection refused" {
		t.Errorf("expected connection error evidence, got %v", f.Evidence["error"])
	}
}

func TestCheckKubernetesIncompleteInventory(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.CollectionErrors = []string{
		"unable to list pods",
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S002")
	if f.Status != StatusWarning {
		t.Errorf("expected warning for incomplete inventory, got %q", f.Status)
	}
	if f.Evidence["collection_errors"] == nil {
		t.Error("expected collection errors in evidence")
	}
}

func TestCheckKubernetesFailedPod(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:         "api",
			Namespace:    "production",
			Phase:        "Failed",
			RestartCount: 2,
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S003")
	if f.Status != StatusCritical {
		t.Errorf("expected critical status for failed pod, got %q", f.Status)
	}
	if f.Asset != "production/api" {
		t.Errorf("unexpected asset: %q", f.Asset)
	}
}

func TestCheckKubernetesPendingPod(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "worker",
			Namespace: "jobs",
			Phase:     "Pending",
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S004")
	if f.Status != StatusWarning {
		t.Errorf("expected warning status for pending pod, got %q", f.Status)
	}
}

func TestCheckKubernetesHighRestartCount(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:         "api",
			Namespace:    "production",
			Phase:        "Running",
			RestartCount: 5,
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S005")
	if f.Status != StatusWarning {
		t.Errorf("expected warning status for high restart count, got %q", f.Status)
	}
	if f.Evidence["restart_count"] != int32(5) {
		t.Errorf("expected restart count 5, got %v", f.Evidence["restart_count"])
	}
}

func TestCheckKubernetesUnderReplicatedDeployment(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Deployments = []k8sinventory.Deployment{
		{
			Name:              "api",
			Namespace:         "production",
			Replicas:          3,
			ReadyReplicas:     2,
			AvailableReplicas: 2,
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S006")
	if f.Status != StatusWarning {
		t.Errorf("expected warning status for under-replicated deployment, got %q", f.Status)
	}
	if f.Evidence["desired_replicas"] != int32(3) {
		t.Errorf("expected 3 desired replicas, got %v", f.Evidence["desired_replicas"])
	}
}

func TestCheckKubernetesExposedService(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Services = []k8sinventory.Service{
		{
			Name:        "public-api",
			Namespace:   "production",
			Type:        "LoadBalancer",
			ClusterIP:   "10.0.0.10",
			ExternalIPs: []string{"203.0.113.10"},
			Ports: []k8sinventory.ServicePort{
				{
					Protocol: "TCP",
					Port:     443,
				},
			},
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S007")
	if f.Status != StatusWarning {
		t.Errorf("expected warning status for exposed service, got %q", f.Status)
	}
	if f.Asset != "production/public-api" {
		t.Errorf("unexpected asset: %q", f.Asset)
	}
}

func TestCheckKubernetesZeroDesiredReplicas(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Deployments = []k8sinventory.Deployment{
		{
			Name:          "scaled-down",
			Namespace:     "production",
			Replicas:      0,
			ReadyReplicas: 0,
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S006")
	if f.Status != StatusPass {
		t.Errorf("expected pass for zero desired replicas, got %q", f.Status)
	}
}

func TestCheckKubernetesIncompleteInventoryDoesNotReportCleanResults(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.CollectionErrors = []string{
		"unable to list pods",
	}

	checkKubernetes(&r, inv)

	collection := findKubernetesFinding(t, r, "K8S002")
	if collection.Status != StatusWarning {
		t.Errorf("expected K8S002 warning, got %q", collection.Status)
	}

	for _, finding := range r.Findings {
		switch finding.ID {
		case "K8S003", "K8S004", "K8S005", "K8S006", "K8S007":
			if finding.Status == StatusPass {
				t.Errorf(
					"%s should not report pass when inventory is incomplete",
					finding.ID,
				)
			}
		}
	}
}

func kubernetesCollectionStatus() map[string]k8sinventory.CollectionResult {
	return map[string]k8sinventory.CollectionResult{
		"nodes":                 {Status: k8sinventory.CollectionSuccess},
		"namespaces":            {Status: k8sinventory.CollectionSuccess},
		"service_accounts":      {Status: k8sinventory.CollectionSuccess},
		"pods":                  {Status: k8sinventory.CollectionSuccess},
		"deployments":           {Status: k8sinventory.CollectionSuccess},
		"services":              {Status: k8sinventory.CollectionSuccess},
		"persistent_volumes":    {Status: k8sinventory.CollectionSuccess},
		"storage_classes":       {Status: k8sinventory.CollectionSuccess},
		"roles":                 {Status: k8sinventory.CollectionSuccess},
		"cluster_roles":         {Status: k8sinventory.CollectionSuccess},
		"role_bindings":         {Status: k8sinventory.CollectionSuccess},
		"cluster_role_bindings": {Status: k8sinventory.CollectionSuccess},
	}
}

func TestCheckKubernetesPassesWhenUnrelatedResourceCollectionFails(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()

	status := kubernetesCollectionStatus()
	status["storage_classes"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "storage API unavailable",
	}
	inv.Kubernetes.CollectionStatus = status
	inv.Kubernetes.CollectionErrors = []string{"storage API unavailable"}

	checkKubernetes(&r, inv)

	for _, id := range []string{"K8S003", "K8S004", "K8S005"} {
		f := findKubernetesFinding(t, r, id)
		if f.Status != StatusPass {
			t.Errorf("%s should pass because pod collection succeeded, got %q", id, f.Status)
		}
	}

	collection := findKubernetesFinding(t, r, "K8S002")
	if collection.Status != StatusWarning {
		t.Errorf("expected K8S002 warning, got %q", collection.Status)
	}
}

func TestCheckKubernetesFailedPodCollectionSuppressesPodPassesOnly(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()

	status := kubernetesCollectionStatus()
	status["pods"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "unable to list pods",
	}
	inv.Kubernetes.CollectionStatus = status
	inv.Kubernetes.CollectionErrors = []string{"unable to list pods"}

	checkKubernetes(&r, inv)

	for _, id := range []string{"K8S003", "K8S004", "K8S005"} {
		for _, finding := range r.Findings {
			if finding.ID == id && finding.Status == StatusPass {
				t.Errorf("%s must not pass when pod collection failed", id)
			}
		}
	}

	for _, id := range []string{"K8S006", "K8S007"} {
		f := findKubernetesFinding(t, r, id)
		if f.Status != StatusPass {
			t.Errorf("%s should pass because its resource collection succeeded, got %q", id, f.Status)
		}
	}
}

func TestCheckKubernetesRetainsObservedFailedPodWhenPodCollectionFails(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()

	status := kubernetesCollectionStatus()
	status["pods"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "partial pod collection",
	}
	inv.Kubernetes.CollectionStatus = status
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "api",
			Namespace: "production",
			Phase:     "Failed",
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S003")
	if f.Status != StatusCritical {
		t.Errorf("expected observed failed pod to remain critical, got %q", f.Status)
	}

	for _, id := range []string{"K8S004", "K8S005"} {
		for _, finding := range r.Findings {
			if finding.ID == id && finding.Status == StatusPass {
				t.Errorf("%s must not pass when pod collection failed", id)
			}
		}
	}
}

func TestCheckKubernetesMissingCollectionStatusIsIncomplete(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()

	status := kubernetesCollectionStatus()
	delete(status, "storage_classes")
	inv.Kubernetes.CollectionStatus = status

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S002")
	if f.Status != StatusWarning {
		t.Fatalf("expected warning for missing collection status, got %q", f.Status)
	}

	unknown, ok := f.Evidence["unknown_resources"].(map[string]string)
	if !ok {
		t.Fatalf("expected unknown_resources evidence, got %T", f.Evidence["unknown_resources"])
	}
	if unknown["storage_classes"] != "missing status entry" {
		t.Errorf("unexpected missing status evidence: %v", unknown)
	}
}

func TestCheckKubernetesUnknownCollectionStatusIsIncomplete(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()

	status := kubernetesCollectionStatus()
	status["pods"] = k8sinventory.CollectionResult{
		Status: "unknown",
	}
	inv.Kubernetes.CollectionStatus = status

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S002")
	if f.Status != StatusWarning {
		t.Fatalf("expected warning for unknown collection status, got %q", f.Status)
	}

	unknown, ok := f.Evidence["unknown_resources"].(map[string]string)
	if !ok {
		t.Fatalf("expected unknown_resources evidence, got %T", f.Evidence["unknown_resources"])
	}
	if unknown["pods"] != `unrecognized status: "unknown"` {
		t.Errorf("unexpected unknown status evidence: %v", unknown)
	}
}

func TestCheckKubernetesPrivilegedContainers(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	privileged := true

	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "api",
			Namespace: "production",
			Containers: []k8sinventory.ContainerResource{
				{
					Name: "web",
					SecurityContext: &k8sinventory.ContainerSecurityContext{
						Privileged: &privileged,
					},
				},
			},
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S010")
	if f.Status != StatusCritical {
		t.Errorf("expected critical status, got %q", f.Status)
	}
	if f.Severity != "high" {
		t.Errorf("expected high severity, got %q", f.Severity)
	}
	if f.Asset != "production/api/web" {
		t.Errorf("unexpected asset: %q", f.Asset)
	}
	if f.Evidence["privileged"] != true {
		t.Errorf("expected privileged=true evidence, got %v", f.Evidence["privileged"])
	}
	if r.Summary.Critical != 1 {
		t.Errorf("expected one critical finding, got %d", r.Summary.Critical)
	}
	if r.OverallStatus != StatusCritical {
		t.Errorf("expected critical overall status, got %q", r.OverallStatus)
	}

	var coverage *Coverage
	for i := range r.Coverage {
		if r.Coverage[i].Category == "workload_security" {
			coverage = &r.Coverage[i]
			break
		}
	}
	if coverage == nil {
		t.Fatal("expected workload security coverage")
	}
	if coverage.Status != CoverageCompleted {
		t.Errorf("unexpected workload security coverage: %+v", *coverage)
	}
	if coverage.ResourceCount != 1 {
		t.Errorf("expected one assessed pod, got %d", coverage.ResourceCount)
	}
}

func TestCheckKubernetesPrivilegedContainersIgnoresFalseAndUnset(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	notPrivileged := false

	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "api",
			Namespace: "production",
			Containers: []k8sinventory.ContainerResource{
				{
					Name: "web",
					SecurityContext: &k8sinventory.ContainerSecurityContext{
						Privileged: &notPrivileged,
					},
				},
				{
					Name:            "worker",
					SecurityContext: &k8sinventory.ContainerSecurityContext{},
				},
				{
					Name: "sidecar",
				},
			},
		},
	}

	checkKubernetes(&r, inv)

	for _, finding := range r.Findings {
		if finding.ID == "K8S010" {
			t.Errorf("unexpected privileged-container finding: %+v", finding)
		}
	}
}

func TestCheckKubernetesPrivilegedContainersWithIncompletePodCollection(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	privileged := true

	status := kubernetesCollectionStatus()
	status["pods"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "partial pod collection",
	}
	inv.Kubernetes.CollectionStatus = status
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "api",
			Namespace: "production",
			Containers: []k8sinventory.ContainerResource{
				{
					Name: "web",
					SecurityContext: &k8sinventory.ContainerSecurityContext{
						Privileged: &privileged,
					},
				},
			},
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S010")
	if f.Status != StatusCritical {
		t.Errorf("expected observed privileged container to remain critical, got %q", f.Status)
	}

	var coverage *Coverage
	for i := range r.Coverage {
		if r.Coverage[i].Category == "workload_security" {
			coverage = &r.Coverage[i]
			break
		}
	}
	if coverage == nil {
		t.Fatal("expected workload security coverage")
	}
	if coverage.Status != CoveragePartial {
		t.Errorf("expected partial workload security coverage, got %q", coverage.Status)
	}
}

func TestCheckKubernetesHostPathVolumes(t *testing.T) {
	tests := []struct {
		name           string
		mounts         []k8sinventory.ContainerMount
		wantStatus     Status
		wantSeverity   string
		wantReadOnly   bool
		wantMountCount int
	}{
		{
			name: "writable mount",
			mounts: []k8sinventory.ContainerMount{
				{VolumeName: "host-data", MountPath: "/data", ReadOnly: false},
			},
			wantStatus: StatusCritical, wantSeverity: "high",
			wantReadOnly: false, wantMountCount: 1,
		},
		{
			name: "read-only mount",
			mounts: []k8sinventory.ContainerMount{
				{VolumeName: "host-data", MountPath: "/data", ReadOnly: true},
			},
			wantStatus: StatusWarning, wantSeverity: "medium",
			wantReadOnly: true, wantMountCount: 1,
		},
		{
			name:       "unmounted volume",
			mounts:     nil,
			wantStatus: StatusWarning, wantSeverity: "low",
			wantMountCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport()
			inv := kubernetesTestInventory()
			inv.Kubernetes.Pods = []k8sinventory.Pod{
				{
					Name:      "api",
					Namespace: "production",
					HostPathVolumes: []k8sinventory.HostPathVolume{
						{Name: "host-data", Path: "/var/lib/app", Type: "Directory"},
					},
					Containers: []k8sinventory.ContainerResource{
						{Name: "web", Mounts: tt.mounts},
					},
				},
			}

			checkKubernetes(&r, inv)

			f := findKubernetesFinding(t, r, "K8S011")
			if f.Status != tt.wantStatus {
				t.Errorf("expected status %q, got %q", tt.wantStatus, f.Status)
			}
			if f.Severity != tt.wantSeverity {
				t.Errorf("expected severity %q, got %q", tt.wantSeverity, f.Severity)
			}
			if f.Asset != "production/api/host-data" {
				t.Errorf("unexpected asset: %q", f.Asset)
			}
			if f.Evidence["host_path"] != "/var/lib/app" {
				t.Errorf("unexpected host_path evidence: %v", f.Evidence["host_path"])
			}
			if mounts, ok := f.Evidence["mounts"].([]map[string]any); !ok || len(mounts) != tt.wantMountCount {
				t.Errorf("expected %d mount evidence entries, got %#v", tt.wantMountCount, f.Evidence["mounts"])
			}
		})
	}
}

func TestCheckKubernetesHostPathVolumeAggregatesMounts(t *testing.T) {
	r := NewReport()
	inv := kubernetesTestInventory()
	inv.Kubernetes.Pods = []k8sinventory.Pod{
		{
			Name:      "api",
			Namespace: "production",
			HostPathVolumes: []k8sinventory.HostPathVolume{
				{Name: "host-data", Path: "/var/lib/app", Type: "Directory"},
			},
			Containers: []k8sinventory.ContainerResource{
				{
					Name: "web",
					Mounts: []k8sinventory.ContainerMount{
						{VolumeName: "host-data", MountPath: "/data", ReadOnly: true},
					},
				},
				{
					Name: "init-setup",
					Init: true,
					Mounts: []k8sinventory.ContainerMount{
						{VolumeName: "host-data", MountPath: "/setup", ReadOnly: false},
					},
				},
			},
		},
	}

	checkKubernetes(&r, inv)

	f := findKubernetesFinding(t, r, "K8S011")
	if f.Status != StatusCritical || f.Severity != "high" {
		t.Errorf("writable mount should take precedence, got status=%q severity=%q", f.Status, f.Severity)
	}
	mounts, ok := f.Evidence["mounts"].([]map[string]any)
	if !ok {
		t.Fatalf("expected structured mount evidence, got %T", f.Evidence["mounts"])
	}
	if len(mounts) != 2 {
		t.Fatalf("expected two aggregated mounts, got %d", len(mounts))
	}
}

func TestCheckKubernetesHostNamespaceSharing(t *testing.T) {
	tests := []struct {
		name        string
		hostNet     bool
		hostPID     bool
		hostIPC     bool
		wantStatus  Status
		wantModes   []string
		wantFinding bool
	}{
		{
			name:        "host network only",
			hostNet:     true,
			wantStatus:  StatusWarning,
			wantModes:   []string{"hostNetwork"},
			wantFinding: true,
		},
		{
			name:        "host PID only",
			hostPID:     true,
			wantStatus:  StatusCritical,
			wantModes:   []string{"hostPID"},
			wantFinding: true,
		},
		{
			name:        "host IPC only",
			hostIPC:     true,
			wantStatus:  StatusCritical,
			wantModes:   []string{"hostIPC"},
			wantFinding: true,
		},
		{
			name:        "multiple host namespaces",
			hostNet:     true,
			hostPID:     true,
			hostIPC:     true,
			wantStatus:  StatusCritical,
			wantModes:   []string{"hostNetwork", "hostPID", "hostIPC"},
			wantFinding: true,
		},
		{
			name:        "no host namespace sharing",
			wantFinding: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport()
			inv := kubernetesTestInventory()
			inv.Kubernetes.Pods = []k8sinventory.Pod{
				{
					Name:        "api",
					Namespace:   "production",
					HostNetwork: tt.hostNet,
					HostPID:     tt.hostPID,
					HostIPC:     tt.hostIPC,
				},
			}

			checkKubernetes(&r, inv)

			var finding *Finding
			for i := range r.Findings {
				if r.Findings[i].ID == "K8S012" {
					finding = &r.Findings[i]
					break
				}
			}

			if !tt.wantFinding {
				if finding != nil {
					t.Fatalf("expected no K8S012 finding, got %+v", *finding)
				}
				return
			}

			if finding == nil {
				t.Fatal("expected K8S012 finding")
			}
			if finding.Asset != "production/api" {
				t.Errorf("unexpected asset: %q", finding.Asset)
			}
			if finding.Status != tt.wantStatus {
				t.Errorf("expected status %q, got %q", tt.wantStatus, finding.Status)
			}
			if !reflect.DeepEqual(finding.Evidence["enabled_modes"], tt.wantModes) {
				t.Errorf("expected enabled modes %v, got %v", tt.wantModes, finding.Evidence["enabled_modes"])
			}
			if finding.Evidence["host_network"] != tt.hostNet ||
				finding.Evidence["host_pid"] != tt.hostPID ||
				finding.Evidence["host_ipc"] != tt.hostIPC {
				t.Errorf("unexpected namespace evidence: %#v", finding.Evidence)
			}
		})
	}
}

func TestCheckKubernetesRootExecution(t *testing.T) {
	rootUID := int64(0)
	nonRootUID := int64(1000)
	runAsNonRootTrue := true
	runAsNonRootFalse := false

	tests := []struct {
		name         string
		podSecurity  *k8sinventory.PodSecurityContext
		containerSec *k8sinventory.ContainerSecurityContext
		runtimeUser  *k8sinventory.RuntimeUser
		wantFinding  bool
		wantStatus   Status
		wantSeverity string
		wantReason   string
	}{
		{
			name:         "container configured UID zero",
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsUser: &rootUID},
			wantFinding:  true, wantStatus: StatusCritical, wantSeverity: "high",
			wantReason: "configured_uid_zero",
		},
		{
			name:        "pod configured UID zero",
			podSecurity: &k8sinventory.PodSecurityContext{RunAsUser: &rootUID},
			wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high",
			wantReason: "configured_uid_zero",
		},
		{
			name:        "runtime UID zero",
			runtimeUser: &k8sinventory.RuntimeUser{UID: 0, GID: 0},
			wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high",
			wantReason: "runtime_uid_zero",
		},
		{
			name:         "explicit run as non root false",
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsNonRoot: &runAsNonRootFalse},
			wantFinding:  true, wantStatus: StatusWarning, wantSeverity: "medium",
			wantReason: "run_as_non_root_disabled",
		},
		{
			name:        "missing enforcement and unknown runtime UID",
			wantFinding: true, wantStatus: StatusWarning, wantSeverity: "low",
			wantReason: "non_root_not_enforced",
		},
		{
			name:         "explicit non root true",
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsNonRoot: &runAsNonRootTrue},
			wantFinding:  false,
		},
		{
			name:         "configured nonzero UID",
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsUser: &nonRootUID},
			wantFinding:  false,
		},
		{
			name:         "container nonzero UID overrides pod zero UID",
			podSecurity:  &k8sinventory.PodSecurityContext{RunAsUser: &rootUID},
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsUser: &nonRootUID},
			wantFinding:  false,
		},
		{
			name:         "runtime root overrides non root policy",
			containerSec: &k8sinventory.ContainerSecurityContext{RunAsNonRoot: &runAsNonRootTrue},
			runtimeUser:  &k8sinventory.RuntimeUser{UID: 0, GID: 0},
			wantFinding:  true, wantStatus: StatusCritical, wantSeverity: "high",
			wantReason: "runtime_uid_zero",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport()
			inv := kubernetesTestInventory()
			inv.Kubernetes.Pods = []k8sinventory.Pod{
				{
					Name:            "api",
					Namespace:       "production",
					SecurityContext: tt.podSecurity,
					Containers: []k8sinventory.ContainerResource{
						{
							Name:            "web",
							SecurityContext: tt.containerSec,
							RuntimeUser:     tt.runtimeUser,
						},
					},
				},
			}

			checkKubernetes(&r, inv)

			var finding *Finding
			for i := range r.Findings {
				if r.Findings[i].ID == "K8S013" {
					finding = &r.Findings[i]
					break
				}
			}

			if !tt.wantFinding {
				if finding != nil {
					t.Fatalf("expected no K8S013 finding, got %+v", *finding)
				}
				return
			}

			if finding == nil {
				t.Fatal("expected K8S013 finding")
			}
			if finding.Status != tt.wantStatus || finding.Severity != tt.wantSeverity {
				t.Errorf("expected status=%q severity=%q, got status=%q severity=%q",
					tt.wantStatus, tt.wantSeverity, finding.Status, finding.Severity)
			}
			if finding.Evidence["reason"] != tt.wantReason {
				t.Errorf("expected reason %q, got %v", tt.wantReason, finding.Evidence["reason"])
			}
			if finding.Asset != "production/api/web" {
				t.Errorf("unexpected asset: %q", finding.Asset)
			}
		})
	}
}

func TestCheckKubernetesDangerousCapabilities(t *testing.T) {
	tests := []struct {
		name         string
		add          []string
		drop         []string
		init         bool
		wantFinding  bool
		wantStatus   Status
		wantSeverity string
	}{
		{name: "SYS_ADMIN is critical", add: []string{"SYS_ADMIN"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "CAP prefix is normalized", add: []string{"CAP_SYS_ADMIN"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "SYS_MODULE is critical", add: []string{"SYS_MODULE"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "SYS_RAWIO is critical", add: []string{"SYS_RAWIO"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "SYS_PTRACE is critical", add: []string{"SYS_PTRACE"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "NET_ADMIN is high risk", add: []string{"NET_ADMIN"}, wantFinding: true, wantStatus: StatusWarning, wantSeverity: "high"},
		{name: "DAC_OVERRIDE is high risk", add: []string{"DAC_OVERRIDE"}, wantFinding: true, wantStatus: StatusWarning, wantSeverity: "high"},
		{name: "ordinary addition is medium risk", add: []string{"CHOWN"}, wantFinding: true, wantStatus: StatusWarning, wantSeverity: "medium"},
		{name: "drop all without additions is clean", drop: []string{"ALL"}, wantFinding: false},
		{name: "drop all does not cancel dangerous addition", add: []string{"SYS_ADMIN"}, drop: []string{"ALL"}, wantFinding: true, wantStatus: StatusCritical, wantSeverity: "high"},
		{name: "init container is assessed", add: []string{"NET_RAW"}, init: true, wantFinding: true, wantStatus: StatusWarning, wantSeverity: "high"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport()
			inv := kubernetesTestInventory()
			inv.Kubernetes.Pods = []k8sinventory.Pod{
				{
					Name:      "api",
					Namespace: "production",
					Containers: []k8sinventory.ContainerResource{
						{
							Name: "web",
							Init: tt.init,
							SecurityContext: &k8sinventory.ContainerSecurityContext{
								CapabilitiesAdd:  tt.add,
								CapabilitiesDrop: tt.drop,
							},
						},
					},
				},
			}

			checkKubernetes(&r, inv)

			var findings []Finding
			for _, finding := range r.Findings {
				if finding.ID == "K8S014" {
					findings = append(findings, finding)
				}
			}

			if !tt.wantFinding {
				if len(findings) != 0 {
					t.Fatalf("expected no K8S014 finding, got %+v", findings)
				}
				return
			}

			if len(findings) != 1 {
				t.Fatalf("expected one K8S014 finding, got %d: %+v", len(findings), findings)
			}
			finding := findings[0]
			if finding.Status != tt.wantStatus || finding.Severity != tt.wantSeverity {
				t.Errorf("expected status=%q severity=%q, got status=%q severity=%q",
					tt.wantStatus, tt.wantSeverity, finding.Status, finding.Severity)
			}
			if finding.Asset != "production/api/web" {
				t.Errorf("unexpected asset: %q", finding.Asset)
			}
			if finding.Evidence["init"] != tt.init {
				t.Errorf("expected init=%v in evidence, got %v", tt.init, finding.Evidence["init"])
			}
			if _, ok := finding.Evidence["added_capabilities"]; !ok {
				t.Error("expected added_capabilities evidence")
			}
			if _, ok := finding.Evidence["dropped_capabilities"]; !ok {
				t.Error("expected dropped_capabilities evidence")
			}
		})
	}
}

func TestCheckKubernetesPrivilegeEscalation(t *testing.T) {
	allow := true
	deny := false
	privileged := true

	tests := []struct {
		name         string
		allow        *bool
		privileged   *bool
		capabilities []string
		init         bool
		wantFinding  bool
		wantSeverity string
		wantReason   string
	}{
		{
			name:         "explicitly enabled",
			allow:        &allow,
			wantFinding:  true,
			wantSeverity: "high",
			wantReason:   "explicitly_enabled",
		},
		{
			name:        "explicitly disabled",
			allow:       &deny,
			wantFinding: false,
		},
		{
			name:         "unset defaults to allowed",
			wantFinding:  true,
			wantSeverity: "medium",
			wantReason:   "default_enabled",
		},
		{
			name:        "privileged container handled by K8S010",
			allow:       &allow,
			privileged:  &privileged,
			wantFinding: false,
		},
		{
			name:         "SYS_ADMIN handled by K8S014",
			allow:        &allow,
			capabilities: []string{"CAP_SYS_ADMIN"},
			wantFinding:  false,
		},
		{
			name:         "init container explicitly enabled",
			allow:        &allow,
			init:         true,
			wantFinding:  true,
			wantSeverity: "high",
			wantReason:   "explicitly_enabled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport()
			inv := kubernetesTestInventory()

			inv.Kubernetes.Pods = []k8sinventory.Pod{
				{
					Name:      "api",
					Namespace: "production",
					Containers: []k8sinventory.ContainerResource{
						{
							Name: "web",
							Init: tt.init,
							SecurityContext: &k8sinventory.ContainerSecurityContext{
								AllowPrivilegeEscalation: tt.allow,
								Privileged:               tt.privileged,
								CapabilitiesAdd:          tt.capabilities,
							},
						},
					},
				},
			}

			checkKubernetes(&r, inv)

			var findings []Finding
			for _, finding := range r.Findings {
				if finding.ID == "K8S015" {
					findings = append(findings, finding)
				}
			}

			if !tt.wantFinding {
				if len(findings) != 0 {
					t.Fatalf("expected no K8S015 finding, got %+v", findings)
				}
				return
			}

			if len(findings) != 1 {
				t.Fatalf("expected one K8S015 finding, got %d", len(findings))
			}

			f := findings[0]
			if f.Status != StatusWarning {
				t.Errorf("expected warning status, got %q", f.Status)
			}
			if f.Severity != tt.wantSeverity {
				t.Errorf("expected severity %q, got %q", tt.wantSeverity, f.Severity)
			}
			if f.Asset != "production/api/web" {
				t.Errorf("unexpected asset: %q", f.Asset)
			}
			if f.Evidence["reason"] != tt.wantReason {
				t.Errorf("expected reason %q, got %v", tt.wantReason, f.Evidence["reason"])
			}
			if f.Evidence["init"] != tt.init {
				t.Errorf("expected init=%v evidence, got %v", tt.init, f.Evidence["init"])
			}
		})
	}
}
