package checks

import (
	"testing"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func anonymousTestInventory() *k8sinventory.Inventory {
	return &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
	}
}

func anonymousFindings(report Report) []Finding {
	var findings []Finding
	for _, finding := range report.Findings {
		if finding.ID == "K8S020" {
			findings = append(findings, finding)
		}
	}
	return findings
}

func anonymousCoverage(t *testing.T, report Report) Coverage {
	t.Helper()
	for _, coverage := range report.Coverage {
		if coverage.Category == "rbac_anonymous_access" {
			return coverage
		}
	}
	t.Fatal("missing rbac_anonymous_access coverage")
	return Coverage{}
}

func TestCheckKubernetesAnonymousAccessDetectsAnonymousUserAndGroup(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.ClusterRoles = []k8sinventory.ClusterRole{
		{
			Name: "read-only",
			Rules: []k8sinventory.RBACPolicyRule{
				{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}},
			},
		},
	}
	k8s.ClusterRoleBindings = []k8sinventory.ClusterRoleBinding{
		{
			Name:    "anonymous-read",
			RoleRef: k8sinventory.RBACRoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "read-only"},
			Subjects: []k8sinventory.RBACSubject{
				{Kind: "User", Name: "system:anonymous"},
				{Kind: "Group", Name: "system:unauthenticated"},
				{Kind: "User", Name: "system:anonymous"},
				{Kind: "Group", Name: "developers"},
				{Kind: "ServiceAccount", Name: "app", Namespace: "default"},
			},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 {
		t.Fatalf("expected one finding for the binding, got %d", len(findings))
	}

	finding := findings[0]
	if finding.Asset != "ClusterRoleBinding/anonymous-read" {
		t.Errorf("unexpected asset %q", finding.Asset)
	}
	if finding.Status != StatusWarning || finding.Severity != "medium" {
		t.Errorf("expected warning/medium for read-only anonymous access, got %q/%q", finding.Status, finding.Severity)
	}
	if finding.Evidence["role_resolved"] != true {
		t.Errorf("expected resolved role evidence, got %v", finding.Evidence["role_resolved"])
	}
	subjects, ok := finding.Evidence["anonymous_subjects"].([]map[string]string)
	if !ok || len(subjects) != 2 {
		t.Fatalf("expected two distinct anonymous subjects, got %#v", finding.Evidence["anonymous_subjects"])
	}
	if anonymousCoverage(t, report).Status != CoverageCompleted {
		t.Error("expected completed anonymous-access coverage")
	}
}

func TestCheckKubernetesAnonymousAccessNamespacedRoleBinding(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.Roles = []k8sinventory.Role{
		{
			Name:      "pod-reader",
			Namespace: "production",
			Rules: []k8sinventory.RBACPolicyRule{
				{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}},
			},
		},
	}
	k8s.RoleBindings = []k8sinventory.RoleBinding{
		{
			Name:      "unauthenticated-reader",
			Namespace: "production",
			RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "pod-reader"},
			Subjects:  []k8sinventory.RBACSubject{{Kind: "Group", Name: "system:unauthenticated"}},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(findings))
	}
	finding := findings[0]
	if finding.Asset != "production/RoleBinding/unauthenticated-reader" {
		t.Errorf("unexpected asset %q", finding.Asset)
	}
	if finding.Evidence["binding_scope"] != "namespace" || finding.Evidence["namespace"] != "production" {
		t.Errorf("unexpected namespace scope evidence: %#v", finding.Evidence)
	}
	if finding.Evidence["role_resolved"] != true {
		t.Error("expected namespaced Role reference to resolve")
	}
}

func TestCheckKubernetesAnonymousAccessClusterAdminIsCritical(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.ClusterRoles = []k8sinventory.ClusterRole{
		{
			Name: "cluster-admin",
			Rules: []k8sinventory.RBACPolicyRule{
				{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}},
			},
		},
	}
	k8s.ClusterRoleBindings = []k8sinventory.ClusterRoleBinding{
		{
			Name:     "anonymous-admin",
			RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
			Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "system:anonymous"}},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(findings))
	}
	if findings[0].Status != StatusCritical || findings[0].Severity != "critical" {
		t.Errorf("expected critical cluster-admin finding, got %q/%q", findings[0].Status, findings[0].Severity)
	}
}

func TestCheckKubernetesAnonymousAccessElevatesSensitivePermissions(t *testing.T) {
	tests := []struct {
		name string
		rule k8sinventory.RBACPolicyRule
	}{
		{
			name: "wildcard permissions",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"*"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
		},
		{
			name: "secret reads",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"secrets"}},
		},
		{
			name: "workload creation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"create"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
		},
		{
			name: "dangerous RBAC verbs",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"bind"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles"}},
		},
		{
			name: "interactive pod access",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"create"}, APIGroups: []string{""}, Resources: []string{"pods/exec"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			k8s := anonymousTestInventory()
			k8s.ClusterRoles = []k8sinventory.ClusterRole{
				{Name: "sensitive-role", Rules: []k8sinventory.RBACPolicyRule{test.rule}},
			}
			k8s.ClusterRoleBindings = []k8sinventory.ClusterRoleBinding{
				{
					Name:     "anonymous-sensitive",
					RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "sensitive-role"},
					Subjects: []k8sinventory.RBACSubject{{Kind: "Group", Name: "system:unauthenticated"}},
				},
			}

			report := NewReport()
			checkKubernetesAnonymousAccessSecurity(&report, k8s)

			findings := anonymousFindings(report)
			if len(findings) != 1 {
				t.Fatalf("expected one finding, got %d", len(findings))
			}
			if findings[0].Status != StatusWarning || findings[0].Severity != "high" {
				t.Errorf("expected warning/high, got %q/%q", findings[0].Status, findings[0].Severity)
			}
		})
	}
}

func TestCheckKubernetesAnonymousAccessUnresolvedReferenceIsPartial(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.RoleBindings = []k8sinventory.RoleBinding{
		{
			Name:      "orphan-anonymous-binding",
			Namespace: "production",
			RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "missing-role"},
			Subjects:  []k8sinventory.RBACSubject{{Kind: "User", Name: "system:anonymous"}},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 {
		t.Fatalf("expected unresolved anonymous grant finding, got %d", len(findings))
	}
	if findings[0].Evidence["role_resolved"] != false {
		t.Error("expected unresolved role evidence")
	}
	if findings[0].Severity != "unknown" {
		t.Errorf("expected unknown severity, got %q", findings[0].Severity)
	}
	if anonymousCoverage(t, report).Status != CoveragePartial {
		t.Error("expected partial coverage for unresolved role reference")
	}
}

func TestCheckKubernetesAnonymousAccessInvalidClusterRoleBindingReferenceIsNotCritical(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.ClusterRoleBindings = []k8sinventory.ClusterRoleBinding{
		{
			Name:     "invalid-anonymous-binding",
			RoleRef:  k8sinventory.RBACRoleRef{Kind: "Role", Name: "cluster-admin"},
			Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "system:anonymous"}},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %d", len(findings))
	}
	if findings[0].Status == StatusCritical || findings[0].Severity == "critical" {
		t.Error("unresolved cluster-admin reference must not be classified as critical")
	}
	if anonymousCoverage(t, report).Status != CoveragePartial {
		t.Error("expected partial coverage for invalid role reference")
	}
}

func TestCheckKubernetesAnonymousAccessIncompleteCollectionDoesNotPass(t *testing.T) {
	status := kubernetesCollectionStatus()
	status["cluster_role_bindings"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "simulated collection failure",
	}
	k8s := &k8sinventory.Inventory{CollectionStatus: status}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	if anonymousCoverage(t, report).Status != CoveragePartial {
		t.Error("expected partial coverage when a required collection is unavailable")
	}
	for _, finding := range anonymousFindings(report) {
		if finding.Status == StatusPass {
			t.Error("must not report a clean pass when collection is incomplete")
		}
	}
}

func TestCheckKubernetesAnonymousAccessNoGrantPasses(t *testing.T) {
	k8s := anonymousTestInventory()
	k8s.ClusterRoles = []k8sinventory.ClusterRole{
		{Name: "ordinary-role", Rules: []k8sinventory.RBACPolicyRule{{Verbs: []string{"get"}, Resources: []string{"pods"}}}},
	}
	k8s.ClusterRoleBindings = []k8sinventory.ClusterRoleBinding{
		{
			Name:     "ordinary-binding",
			RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "ordinary-role"},
			Subjects: []k8sinventory.RBACSubject{{Kind: "Group", Name: "developers"}},
		},
	}

	report := NewReport()
	checkKubernetesAnonymousAccessSecurity(&report, k8s)

	findings := anonymousFindings(report)
	if len(findings) != 1 || findings[0].Status != StatusPass {
		t.Fatalf("expected one clean-pass finding, got %+v", findings)
	}
	if anonymousCoverage(t, report).Status != CoverageCompleted {
		t.Error("expected completed coverage")
	}
}
