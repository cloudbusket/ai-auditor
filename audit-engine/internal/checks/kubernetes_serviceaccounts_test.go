package checks

import (
	"reflect"
	"testing"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func TestKubernetesServiceAccountPrivilegeReasons(t *testing.T) {
	tests := []struct {
		name     string
		rule     k8sinventory.RBACPolicyRule
		expected []string
	}{
		{
			name: "core pods create",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"pods"},
			},
			expected: []string{"create_workloads"},
		},
		{
			name: "apps deployments create",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"},
			},
			expected: []string{"create_workloads"},
		},
		{
			name: "batch jobs create",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"batch"}, Resources: []string{"jobs"},
			},
			expected: []string{"create_workloads"},
		},
		{
			name: "apps group does not match core pods",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"apps"}, Resources: []string{"pods"},
			},
		},
		{
			name: "core group does not match apps deployments",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"deployments"},
			},
		},
		{
			name: "batch group does not match core pods",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"batch"}, Resources: []string{"pods"},
			},
		},
		{
			name: "wildcard group grants core pod creation",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"*"}, Resources: []string{"pods"},
			},
			expected: []string{"wildcard_permissions", "create_workloads"},
		},
		{
			name: "apps wildcard resources grants workload creation",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{"apps"}, Resources: []string{"*"},
			},
			expected: []string{"wildcard_permissions", "create_workloads"},
		},
		{
			name: "core secret read",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"secrets"},
			},
			expected: []string{"read_secrets"},
		},
		{
			name: "apps secrets are not core secret access",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"get"}, APIGroups: []string{"apps"}, Resources: []string{"secrets"},
			},
		},
		{
			name: "interactive pod exec",
			rule: k8sinventory.RBACPolicyRule{
				Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"pods/exec"},
			},
			expected: []string{"interactive_pod_access"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesServiceAccountPrivilegeReasons(tt.rule)
			if len(got) != len(tt.expected) ||
				(len(tt.expected) > 0 && !reflect.DeepEqual(got, tt.expected)) {
				t.Errorf("expected reasons %v, got %v", tt.expected, got)
			}
		})
	}
}

func TestCheckKubernetesServiceAccountClusterAdminWithTokenAutomountDisabled(t *testing.T) {
	disabled := false
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "controller", Namespace: "production"},
		},
		Pods: []k8sinventory.Pod{
			{
				Name: "controller-0", Namespace: "production",
				ServiceAccountName:           "controller",
				AutomountServiceAccountToken: &disabled,
			},
		},
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name:              "cluster-admin",
				Labels:            map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
				Annotations:       map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
				MetadataCollected: true,
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:              "controller-admin",
				Labels:            map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
				Annotations:       map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
				MetadataCollected: true,
				RoleRef:           k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "controller", Namespace: "production"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusCritical {
		t.Fatalf("expected critical status for cluster-admin grant, got %q", finding.Status)
	}
	if finding.Severity != "critical" {
		t.Fatalf("expected critical severity for cluster-admin grant, got %q", finding.Severity)
	}
	if finding.Asset != "production/controller" {
		t.Errorf("unexpected finding asset %q", finding.Asset)
	}

	reasons, ok := finding.Evidence["privilege_reasons"].(map[string]bool)
	if !ok || !reasons["cluster_wide_unrestricted_access"] {
		t.Errorf("expected cluster_wide_unrestricted_access privilege reason, got %#v", finding.Evidence["privilege_reasons"])
	}

	privileges, ok := finding.Evidence["privileges"].([]map[string]any)
	if !ok || len(privileges) != 1 {
		t.Fatalf("expected one privilege rule in evidence, got %#v", finding.Evidence["privileges"])
	}
	if privileges[0]["binding_kind"] != "ClusterRoleBinding" ||
		privileges[0]["binding_name"] != "controller-admin" ||
		privileges[0]["scope"] != "cluster" ||
		privileges[0]["role_kind"] != "ClusterRole" ||
		privileges[0]["role_name"] != "cluster-admin" {
		t.Errorf("expected privilege evidence to identify its granting binding and role, got %#v", privileges[0])
	}

	assertMetadata := func(evidence map[string]any, key string) {
		t.Helper()
		metadata, ok := evidence[key].(map[string]any)
		if !ok {
			t.Fatalf("expected %s metadata map, got %#v", key, evidence[key])
		}
		if metadata["classification"] != "bootstrap_managed" ||
			metadata["autoupdate_enabled"] != true {
			t.Errorf("expected %s to be bootstrap-managed with autoupdate enabled, got %#v", key, metadata)
		}
	}
	assertMetadata(privileges[0], "binding_metadata")
	assertMetadata(privileges[0], "role_metadata")

	bindings, ok := finding.Evidence["bindings"].([]map[string]any)
	if !ok || len(bindings) != 1 {
		t.Fatalf("expected one binding evidence record, got %#v", finding.Evidence["bindings"])
	}
	assertMetadata(bindings[0], "binding_metadata")
	assertMetadata(bindings[0], "role_metadata")
	if finding.Evidence["token_exposure"] != "disabled_on_observed_workloads" {
		t.Errorf("expected disabled token automount evidence, got %#v", finding.Evidence["token_exposure"])
	}
	if finding.Evidence["workload_count"] != 1 {
		t.Errorf("expected one observed workload, got %#v", finding.Evidence["workload_count"])
	}

	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoverageCompleted {
		t.Errorf("expected completed ServiceAccount coverage, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesServiceAccountEmptyClusterAdminRoleIsNotElevated(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "controller", Namespace: "production"},
		},
		ClusterRoles: []k8sinventory.ClusterRole{{Name: "cluster-admin"}},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:    "controller-admin",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "controller", Namespace: "production"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusPass {
		t.Fatalf("empty cluster-admin role must not create a privilege finding; got %q", finding.Status)
	}
	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoverageCompleted {
		t.Errorf("expected completed ServiceAccount coverage, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesServiceAccountCustomClusterWideUnrestrictedGrant(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "operator", Namespace: "production"},
		},
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "custom-unrestricted",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:    "operator-unrestricted",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "custom-unrestricted"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "operator", Namespace: "production"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusCritical || finding.Severity != "critical" {
		t.Fatalf("expected critical for verified cluster-wide unrestricted grant; got %q/%q", finding.Status, finding.Severity)
	}
	reasons, ok := finding.Evidence["privilege_reasons"].(map[string]bool)
	if !ok || !reasons["cluster_wide_unrestricted_access"] {
		t.Errorf("expected cluster-wide unrestricted reason, got %#v", finding.Evidence["privilege_reasons"])
	}
}

func TestCheckKubernetesServiceAccountNamespacedWildcardGrantIsNotCritical(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "operator", Namespace: "production"},
		},
		Roles: []k8sinventory.Role{
			{
				Name: "namespace-unrestricted", Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name: "operator-unrestricted", Namespace: "production",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "Role", Name: "namespace-unrestricted"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "operator"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusWarning || finding.Severity != "high" {
		t.Fatalf("expected warning/high for namespace-scoped wildcard grant; got %q/%q", finding.Status, finding.Severity)
	}
	reasons, ok := finding.Evidence["privilege_reasons"].(map[string]bool)
	if !ok || !reasons["wildcard_permissions"] || reasons["cluster_wide_unrestricted_access"] {
		t.Errorf("expected namespace wildcard without cluster-wide unrestricted reason, got %#v", finding.Evidence["privilege_reasons"])
	}
	privileges, ok := finding.Evidence["privileges"].([]map[string]any)
	if !ok || len(privileges) != 1 {
		t.Fatalf("expected one privilege rule in evidence, got %#v", finding.Evidence["privileges"])
	}
	if privileges[0]["binding_kind"] != "RoleBinding" ||
		privileges[0]["binding_name"] != "operator-unrestricted" ||
		privileges[0]["scope"] != "namespace" ||
		privileges[0]["namespace"] != "production" ||
		privileges[0]["role_name"] != "namespace-unrestricted" {
		t.Errorf("expected namespace binding provenance, got %#v", privileges[0])
	}
}

func TestCheckKubernetesServiceAccountNamespacedSecretRead(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "reader", Namespace: "production"},
		},
		Pods: []k8sinventory.Pod{
			{Name: "reader-0", Namespace: "production", ServiceAccountName: "reader"},
		},
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "secret-reader",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "reader-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "secret-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "reader"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusWarning {
		t.Fatalf("expected warning for secret-read grant, got %q", finding.Status)
	}
	if finding.Asset != "production/reader" {
		t.Errorf("unexpected finding asset %q", finding.Asset)
	}

	reasons, ok := finding.Evidence["privilege_reasons"].(map[string]bool)
	if !ok || !reasons["read_secrets"] {
		t.Errorf("expected read_secrets privilege reason, got %#v", finding.Evidence["privilege_reasons"])
	}

	bindings, ok := finding.Evidence["bindings"].([]map[string]any)
	if !ok || len(bindings) != 1 {
		t.Fatalf("expected one binding in evidence, got %#v", finding.Evidence["bindings"])
	}
	if bindings[0]["scope"] != "namespace" || bindings[0]["namespace"] != "production" {
		t.Errorf("expected namespace-scoped grant, got %#v", bindings[0])
	}

	if finding.Evidence["token_exposure"] != "default_permits_automount_on_observed_workload" {
		t.Errorf("expected default token automount context, got %#v", finding.Evidence["token_exposure"])
	}
}

func TestCheckKubernetesServiceAccountUsesImplicitDefaultAccount(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "default", Namespace: "production"},
		},
		Pods: []k8sinventory.Pod{
			{Name: "app-0", Namespace: "production"},
		},
		Roles: []k8sinventory.Role{
			{
				Name:      "secret-reader",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "default-reader",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "secret-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "default"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Asset != "production/default" {
		t.Errorf("expected implicit default ServiceAccount to be assessed, got asset %q", finding.Asset)
	}

	workloads, ok := finding.Evidence["workloads"].([]map[string]any)
	if !ok || len(workloads) != 1 {
		t.Fatalf("expected one associated workload, got %#v", finding.Evidence["workloads"])
	}
	if workloads[0]["pod"] != "app-0" {
		t.Errorf("expected app-0 workload association, got %#v", workloads[0]["pod"])
	}
}

func TestCheckKubernetesServiceAccountNoElevatedPrivileges(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "app", Namespace: "production"},
		},
		Pods: []k8sinventory.Pod{
			{Name: "app-0", Namespace: "production", ServiceAccountName: "app"},
		},
		Roles: []k8sinventory.Role{
			{
				Name:      "pod-reader",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "app-reader",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "pod-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "app"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusPass {
		t.Errorf("expected pass for ordinary pod-read permissions, got %q", finding.Status)
	}
	if finding.Asset != "cluster ServiceAccounts" {
		t.Errorf("unexpected pass finding asset %q", finding.Asset)
	}
	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoverageCompleted {
		t.Errorf("expected completed ServiceAccount coverage, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesServiceAccountWithPartialCollection(t *testing.T) {
	status := kubernetesCollectionStatus()
	failed := status["service_accounts"]
	failed.Status = k8sinventory.CollectionFailed
	failed.Error = "forbidden"
	status["service_accounts"] = failed

	k8s := &k8sinventory.Inventory{
		CollectionStatus: status,
		Pods: []k8sinventory.Pod{
			{Name: "app-0", Namespace: "production"},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	for _, finding := range report.Findings {
		if finding.ID == "K8S019" && finding.Status == StatusPass {
			t.Fatal("K8S019 must not report a clean pass when ServiceAccount collection fails")
		}
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected one ServiceAccount coverage entry, got %+v", report.Coverage)
	}
	if report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial ServiceAccount coverage, got %q", report.Coverage[0].Status)
	}
	if report.Coverage[0].ResourceCount != 1 {
		t.Errorf("expected one collected Pod in resource count, got %d", report.Coverage[0].ResourceCount)
	}
}

func TestCheckKubernetesServiceAccountGroupGrantWithPartialCollection(t *testing.T) {
	status := kubernetesCollectionStatus()
	failed := status["service_accounts"]
	failed.Status = k8sinventory.CollectionFailed
	failed.Error = "forbidden"
	status["service_accounts"] = failed

	k8s := &k8sinventory.Inventory{
		CollectionStatus: status,
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "secret-reader",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:    "all-service-accounts-secret-reader",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "secret-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "Group", Name: "system:serviceaccounts"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	for _, finding := range report.Findings {
		if finding.ID == "K8S019" && finding.Status == StatusPass {
			t.Fatal("K8S019 must not report a clean pass when a built-in group grant cannot be expanded")
		}
	}

	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoveragePartial {
		t.Fatalf("expected partial ServiceAccount coverage, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesServiceAccountIgnoresNonServiceAccountSubjects(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "app", Namespace: "production"},
		},
		Roles: []k8sinventory.Role{
			{
				Name:      "secret-reader",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "human-reader",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "secret-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "User", Name: "alice"},
					{Kind: "Group", Name: "developers"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusPass {
		t.Errorf("expected pass because no ServiceAccount receives the grant, got %q", finding.Status)
	}
}

func TestCheckKubernetesServiceAccountGroupGrants(t *testing.T) {
	tests := []struct {
		name           string
		subjects       []k8sinventory.RBACSubject
		expectedAssets []string
	}{
		{
			name: "all service accounts group",
			subjects: []k8sinventory.RBACSubject{
				{Kind: "Group", Name: "system:serviceaccounts"},
			},
			expectedAssets: []string{"production/reader", "staging/worker"},
		},
		{
			name: "namespace service accounts group",
			subjects: []k8sinventory.RBACSubject{
				{Kind: "Group", Name: "system:serviceaccounts:production"},
			},
			expectedAssets: []string{"production/reader"},
		},
		{
			name: "authenticated group",
			subjects: []k8sinventory.RBACSubject{
				{Kind: "Group", Name: "system:authenticated"},
			},
			expectedAssets: []string{"production/reader", "staging/worker"},
		},
		{
			name: "explicit and group subjects are deduplicated",
			subjects: []k8sinventory.RBACSubject{
				{Kind: "ServiceAccount", Name: "reader", Namespace: "production"},
				{Kind: "Group", Name: "system:serviceaccounts"},
			},
			expectedAssets: []string{"production/reader", "staging/worker"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8s := &k8sinventory.Inventory{
				CollectionStatus: kubernetesCollectionStatus(),
				ServiceAccounts: []k8sinventory.ServiceAccount{
					{Name: "reader", Namespace: "production"},
					{Name: "worker", Namespace: "staging"},
				},
				ClusterRoles: []k8sinventory.ClusterRole{
					{
						Name: "secret-reader",
						Rules: []k8sinventory.RBACPolicyRule{
							{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
						},
					},
				},
				ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
					{
						Name:     "group-secret-reader",
						RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "secret-reader"},
						Subjects: tt.subjects,
					},
				},
			}

			report := NewReport()
			checkKubernetesServiceAccountSecurity(&report, k8s)

			got := make(map[string]Finding)
			for _, finding := range report.Findings {
				if finding.ID == "K8S019" && finding.Status != StatusPass {
					got[finding.Asset] = finding
				}
			}

			if len(got) != len(tt.expectedAssets) {
				t.Fatalf("expected findings for %v, got assets %v", tt.expectedAssets, got)
			}

			for _, asset := range tt.expectedAssets {
				finding, exists := got[asset]
				if !exists {
					t.Errorf("expected K8S019 finding for %s", asset)
					continue
				}
				if finding.Status != StatusWarning {
					t.Errorf("expected warning for %s, got %q", asset, finding.Status)
				}
				bindings, ok := finding.Evidence["bindings"].([]map[string]any)
				if !ok || len(bindings) != 1 {
					t.Errorf("expected exactly one binding for %s, got %#v", asset, finding.Evidence["bindings"])
				}
			}
		})
	}
}

func TestCheckKubernetesServiceAccountTokenAutomountPrecedence(t *testing.T) {
	disabled := false
	enabled := true

	tests := []struct {
		name       string
		podSetting *bool
		expected   string
	}{
		{
			name:     "inherits ServiceAccount disabled setting",
			expected: "disabled_on_observed_workloads",
		},
		{
			name:       "Pod explicitly enables automount",
			podSetting: &enabled,
			expected:   "explicitly_enabled_on_observed_workload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8s := &k8sinventory.Inventory{
				CollectionStatus: kubernetesCollectionStatus(),
				ServiceAccounts: []k8sinventory.ServiceAccount{
					{
						Name:                         "app",
						Namespace:                    "production",
						AutomountServiceAccountToken: &disabled,
					},
				},
				Pods: []k8sinventory.Pod{
					{
						Name:                         "app-0",
						Namespace:                    "production",
						ServiceAccountName:           "app",
						AutomountServiceAccountToken: tt.podSetting,
					},
				},
				Roles: []k8sinventory.Role{
					{
						Name:      "secret-reader",
						Namespace: "production",
						Rules: []k8sinventory.RBACPolicyRule{
							{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
						},
					},
				},
				RoleBindings: []k8sinventory.RoleBinding{
					{
						Name:      "app-reader",
						Namespace: "production",
						RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "secret-reader"},
						Subjects: []k8sinventory.RBACSubject{
							{Kind: "ServiceAccount", Name: "app"},
						},
					},
				},
			}

			report := NewReport()
			checkKubernetesServiceAccountSecurity(&report, k8s)

			finding := findKubernetesFinding(t, report, "K8S019")
			if finding.Evidence["token_exposure"] != tt.expected {
				t.Errorf("expected token exposure %q, got %#v",
					tt.expected, finding.Evidence["token_exposure"])
			}
		})
	}
}

func TestCheckKubernetesServiceAccountMissingInventoryObject(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		Roles: []k8sinventory.Role{
			{
				Name:      "secret-reader",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "missing-account-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "secret-reader"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "missing", Namespace: "production"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S019")
	if finding.Status != StatusWarning {
		t.Errorf("expected elevated privilege finding despite missing inventory object, got %q", finding.Status)
	}
	if finding.Asset != "production/missing" {
		t.Errorf("unexpected finding asset %q", finding.Asset)
	}
	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial coverage for unresolved ServiceAccount, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesServiceAccountUnresolvedRoleReference(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ServiceAccounts: []k8sinventory.ServiceAccount{
			{Name: "app", Namespace: "production"},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "missing-role-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "missing-role"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "ServiceAccount", Name: "app"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesServiceAccountSecurity(&report, k8s)

	for _, finding := range report.Findings {
		if finding.ID == "K8S019" && finding.Status == StatusPass {
			t.Fatal("K8S019 must not report a clean pass with an unresolved Role reference")
		}
	}

	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial coverage for unresolved Role reference, got %+v", report.Coverage)
	}
}
