package checks

import (
	"strings"
	"testing"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func TestCheckKubernetesRBACWildcardPermissions(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		Roles: []k8sinventory.Role{
			{
				Name:              "wildcard-role",
				Namespace:         "production",
				Labels:            map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
				Annotations:       map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
				MetadataCollected: true,
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
				},
			},
			{
				Name:      "unbound-role",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, Resources: []string{"secrets"}},
				},
			},
		},
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "wildcard-cluster-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{"*"}, Resources: []string{"pods"}},
				},
			},
			{
				Name: "wildcard-url-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, NonResourceURLs: []string{"/api/*"}},
				},
			},
			{
				Name: "wildcard-resource-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"get"}, APIGroups: []string{"apps"}, Resources: []string{"*"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:              "role-binding",
				Namespace:         "production",
				RoleRef:           k8sinventory.RBACRoleRef{Kind: "Role", Name: "wildcard-role"},
				Subjects:          []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
				Labels:            map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
				Annotations:       map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
				MetadataCollected: true,
			},
			{
				Name:      "cluster-role-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "wildcard-cluster-role"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "ServiceAccount", Name: "app", Namespace: "production"}},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:     "cluster-wide-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "wildcard-url-role"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "Group", Name: "developers"}},
			},
			{
				Name:     "resource-wildcard-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "wildcard-resource-role"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "bob"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	var findings []Finding
	for _, finding := range report.Findings {
		if finding.ID == "K8S016" && finding.Status == StatusWarning {
			findings = append(findings, finding)
		}
	}

	if len(findings) != 3 {
		t.Fatalf("expected 3 wildcard binding findings, got %d", len(findings))
	}

	expectedAssets := map[string]bool{
		"production/role-binding":         false,
		"production/cluster-role-binding": false,

		"cluster/resource-wildcard-binding": false,
	}

	for _, finding := range findings {
		if _, ok := expectedAssets[finding.Asset]; !ok {
			t.Errorf("unexpected finding asset %q", finding.Asset)
			continue
		}
		expectedAssets[finding.Asset] = true
	}

	for asset, found := range expectedAssets {
		if !found {
			t.Errorf("expected wildcard finding for %q", asset)
		}
	}

	var roleBindingFinding *Finding
	for i := range findings {
		if findings[i].Asset == "production/role-binding" {
			roleBindingFinding = &findings[i]
			break
		}
	}
	if roleBindingFinding == nil {
		t.Fatal("expected production/role-binding wildcard finding")
	}

	assertClassification := func(key string) {
		t.Helper()
		metadata, ok := roleBindingFinding.Evidence[key].(map[string]any)
		if !ok {
			t.Fatalf("expected %s metadata evidence, got %T", key, roleBindingFinding.Evidence[key])
		}
		if got := metadata["classification"]; got != "bootstrap_managed" {
			t.Errorf("expected %s classification bootstrap_managed, got %v", key, got)
		}
		if got := metadata["autoupdate_enabled"]; got != true {
			t.Errorf("expected %s autoupdate_enabled=true, got %v", key, got)
		}
	}
	assertClassification("binding_metadata")
	assertClassification("role_metadata")

	if len(report.Coverage) != 1 || report.Coverage[0].Category != "rbac_security" {
		t.Fatalf("expected one RBAC security coverage record, got %+v", report.Coverage)
	}
	if report.Coverage[0].Status != CoverageCompleted {
		t.Errorf("expected completed RBAC coverage, got %q", report.Coverage[0].Status)
	}
}

func TestCheckKubernetesRBACAssessesAvailableBindingsWithPartialCollection(t *testing.T) {
	status := kubernetesCollectionStatus()
	status["roles"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "simulated Role API failure",
	}

	k8s := &k8sinventory.Inventory{
		CollectionStatus: status,
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "available-wildcard-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, Resources: []string{"pods"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "available-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "available-wildcard-role"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	finding := findKubernetesFinding(t, report, "K8S016")
	if finding.Status != StatusWarning {
		t.Errorf("expected wildcard warning despite partial collection, got %q", finding.Status)
	}

	if len(report.Coverage) != 1 {
		t.Fatalf("expected one RBAC coverage record, got %d", len(report.Coverage))
	}
	if report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial RBAC coverage, got %q", report.Coverage[0].Status)
	}

	for _, finding := range report.Findings {
		if finding.ID == "K8S016" && finding.Status == StatusPass {
			t.Error("must not report a clean pass when RBAC collection is incomplete")
		}
	}
}

func TestCheckKubernetesRBACUnresolvedReferenceProducesPartialCoverage(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "orphan-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "missing-role"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	if len(report.Coverage) != 1 {
		t.Fatalf("expected one RBAC coverage record, got %d", len(report.Coverage))
	}
	if report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial coverage for unresolved reference, got %q", report.Coverage[0].Status)
	}
	if !strings.Contains(report.Coverage[0].Message, "Unresolved role references: 1") {
		t.Errorf("expected unresolved reference count in coverage message, got %q", report.Coverage[0].Message)
	}

	for _, finding := range report.Findings {
		if finding.ID == "K8S016" && finding.Status == StatusPass {
			t.Error("must not report a clean pass when a role reference is unresolved")
		}
	}
}

func TestCheckKubernetesRBACSkipsEmptySubjectsAndDeduplicatesBinding(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "multi-wildcard-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, Resources: []string{"pods"}},
					{Verbs: []string{"get"}, APIGroups: []string{"*"}, Resources: []string{"secrets"}},
				},
			},
			{
				Name: "unbound-subject-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, Resources: []string{"secrets"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:     "multi-rule-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "multi-wildcard-role"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
			{
				Name:    "empty-subject-binding",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "unbound-subject-role"},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	warningCount := 0
	for _, finding := range report.Findings {
		if finding.ID == "K8S016" && finding.Status == StatusWarning {
			warningCount++
			if finding.Asset != "cluster/multi-rule-binding" {
				t.Errorf("unexpected wildcard finding asset %q", finding.Asset)
			}
		}
	}

	if warningCount != 1 {
		t.Errorf("expected exactly one wildcard finding for the binding, got %d", warningCount)
	}
}

func TestCheckKubernetesRBACClusterAdminBindings(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "namespace-admin",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "User", Name: "alice"},
				},
			},
			{
				Name:      "ordinary-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "view"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "Group", Name: "developers"}},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:    "cluster-admin-binding",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "Group", Name: "platform-admins"},
					{Kind: "ServiceAccount", Name: "admin", Namespace: "kube-system"},
				},
			},
			{
				Name:    "empty-subject-admin-binding",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
			},
			{
				Name:    "wrong-kind-binding",
				RoleRef: k8sinventory.RBACRoleRef{Kind: "Role", Name: "cluster-admin"},
				Subjects: []k8sinventory.RBACSubject{
					{Kind: "User", Name: "bob"},
				},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	var findings []Finding
	for _, finding := range report.Findings {
		if finding.ID == "K8S017" && finding.Status == StatusWarning {
			findings = append(findings, finding)
		}
	}

	if len(findings) != 2 {
		t.Fatalf("expected 2 cluster-admin binding findings, got %d", len(findings))
	}

	expected := map[string]string{
		"production/namespace-admin":    "namespace",
		"cluster/cluster-admin-binding": "cluster",
	}

	for _, finding := range findings {
		wantScope, ok := expected[finding.Asset]
		if !ok {
			t.Errorf("unexpected K8S017 asset %q", finding.Asset)
			continue
		}

		if finding.Severity != "high" {
			t.Errorf("%s: expected high severity, got %q", finding.Asset, finding.Severity)
		}

		if resolved, ok := finding.Evidence["role_resolved"].(bool); !ok || resolved {
			t.Errorf("%s: expected unresolved cluster-admin role, got %v", finding.Asset, finding.Evidence["role_resolved"])
		}
		if resolution, ok := finding.Evidence["role_resolution"].(string); !ok || resolution != "unresolved" {
			t.Errorf("%s: expected role_resolution unresolved, got %v", finding.Asset, finding.Evidence["role_resolution"])
		}
		if strings.Contains(strings.ToLower(finding.Message+" "+finding.Description), "unrestricted") {
			t.Errorf("%s: unresolved role must not be described as confirmed unrestricted access", finding.Asset)
		}

		scope, ok := finding.Evidence["binding_scope"].(string)
		if !ok || scope != wantScope {
			t.Errorf("%s: expected binding_scope %q, got %v", finding.Asset, wantScope, finding.Evidence["binding_scope"])
		}

		subjects, ok := finding.Evidence["subjects"].([]map[string]any)
		if !ok || len(subjects) == 0 {
			t.Errorf("%s: expected subject evidence, got %T", finding.Asset, finding.Evidence["subjects"])
		}
		delete(expected, finding.Asset)
	}

	for asset := range expected {
		t.Errorf("missing cluster-admin finding for %q", asset)
	}
}

func TestCheckKubernetesRBACClusterAdminWithPartialCollection(t *testing.T) {
	status := kubernetesCollectionStatus()
	status["cluster_role_bindings"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "simulated ClusterRoleBinding API failure",
	}

	k8s := &k8sinventory.Inventory{
		CollectionStatus: status,
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "namespace-admin",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	found := false
	for _, finding := range report.Findings {
		if finding.ID == "K8S017" && finding.Status == StatusWarning &&
			finding.Asset == "production/namespace-admin" {
			found = true
		}
	}
	if !found {
		t.Error("expected available RoleBinding cluster-admin finding despite partial collection")
	}

	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial RBAC coverage, got %+v", report.Coverage)
	}
}

func TestCheckKubernetesRBACClusterAdminResolvedRoleEvidence(t *testing.T) {
	tests := []struct {
		name           string
		rules          []k8sinventory.RBACPolicyRule
		wantResolution string
		wantRuleCount  int
		wantVerbs      []string
	}{
		{
			name:           "resolved role with no rules",
			rules:          nil,
			wantResolution: "resolved_no_rules",
			wantRuleCount:  0,
		},
		{
			name: "resolved role with wildcard permissions",
			rules: []k8sinventory.RBACPolicyRule{
				{
					Verbs:     []string{"*"},
					APIGroups: []string{"*"},
					Resources: []string{"*"},
				},
			},
			wantResolution: "resolved_with_rules",
			wantRuleCount:  1,
			wantVerbs:      []string{"*"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8s := &k8sinventory.Inventory{
				CollectionStatus: kubernetesCollectionStatus(),
				ClusterRoles: []k8sinventory.ClusterRole{
					{
						Name:              "cluster-admin",
						Rules:             tt.rules,
						Labels:            map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
						Annotations:       map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
						MetadataCollected: true,
					},
				},
				RoleBindings: []k8sinventory.RoleBinding{
					{
						Name:              "namespace-admin",
						Namespace:         "production",
						RoleRef:           k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
						Subjects:          []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
						MetadataCollected: true,
					},
				},
			}

			report := NewReport()
			checkKubernetesRBACSecurity(&report, k8s)

			var finding *Finding
			for i := range report.Findings {
				if report.Findings[i].ID == "K8S017" &&
					report.Findings[i].Asset == "production/namespace-admin" {
					finding = &report.Findings[i]
					break
				}
			}
			if finding == nil {
				t.Fatal("expected K8S017 finding for resolved cluster-admin role")
			}

			if resolved, ok := finding.Evidence["role_resolved"].(bool); !ok || !resolved {
				t.Errorf("expected role_resolved true, got %v", finding.Evidence["role_resolved"])
			}
			if got := finding.Evidence["role_resolution"]; got != tt.wantResolution {
				t.Errorf("expected role_resolution %q, got %v", tt.wantResolution, got)
			}
			if got := finding.Evidence["effective_rule_count"]; got != tt.wantRuleCount {
				t.Errorf("expected effective_rule_count %d, got %v", tt.wantRuleCount, got)
			}

			roleRules, ok := finding.Evidence["role_rules"].([]map[string]any)
			if !ok || len(roleRules) != tt.wantRuleCount {
				t.Fatalf("expected %d role rule evidence entries, got %T (%v)", tt.wantRuleCount, finding.Evidence["role_rules"], finding.Evidence["role_rules"])
			}
			if len(tt.wantVerbs) > 0 {
				verbs, ok := roleRules[0]["verbs"].([]string)
				if !ok || len(verbs) != len(tt.wantVerbs) || verbs[0] != tt.wantVerbs[0] {
					t.Errorf("expected collected verbs %v, got %v", tt.wantVerbs, roleRules[0]["verbs"])
				}
			}

			contextAssessment, ok := finding.Evidence["context_assessment"].(map[string]any)
			if !ok {
				t.Fatalf("expected context_assessment evidence, got %T", finding.Evidence["context_assessment"])
			}
			if got := contextAssessment["binding_provenance"]; got != "not_bootstrap_marked" {
				t.Errorf("expected independent binding provenance not_bootstrap_marked, got %v", got)
			}
			if got := contextAssessment["role_provenance"]; got != "bootstrap_managed" {
				t.Errorf("expected role provenance bootstrap_managed, got %v", got)
			}

			if tt.wantResolution == "resolved_no_rules" {
				text := strings.ToLower(finding.Message + " " + finding.Description)
				if strings.Contains(text, "grants unrestricted") ||
					strings.Contains(text, "has unrestricted access") {
					t.Error("resolved role with no rules must not be described as confirmed unrestricted access")
				}
			}
		})
	}
}

func TestCheckKubernetesRBACDangerousVerbs(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		Roles: []k8sinventory.Role{
			{
				Name:      "role-manager",
				Namespace: "production",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"bind", "escalate"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles"}},
				},
			},
		},
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "impersonator",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"impersonate"}, APIGroups: []string{""}, Resources: []string{"users", "serviceaccounts"}},
					{Verbs: []string{"impersonate"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"userextras"}},
				},
			},
			{
				Name: "unbound-dangerous-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"bind"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}},
				},
			},
			{
				Name: "wrong-target",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"bind", "escalate", "impersonate"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
				},
			},
		},
		RoleBindings: []k8sinventory.RoleBinding{
			{
				Name:      "role-manager-binding",
				Namespace: "production",
				RoleRef:   k8sinventory.RBACRoleRef{Kind: "Role", Name: "role-manager"},
				Subjects:  []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:     "impersonator-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "impersonator"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "Group", Name: "operators"}},
			},
			{
				Name:     "wrong-target-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "wrong-target"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "bob"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	expected := map[string]bool{
		"production/role-manager-binding": false,
		"cluster/impersonator-binding":    false,
	}
	count := 0
	for _, finding := range report.Findings {
		if finding.ID != "K8S018" || finding.Status != StatusWarning {
			continue
		}
		count++
		if _, ok := expected[finding.Asset]; !ok {
			t.Errorf("unexpected K8S018 finding asset %q", finding.Asset)
			continue
		}
		expected[finding.Asset] = true
		if finding.Severity != "high" {
			t.Errorf("%s: expected high severity, got %q", finding.Asset, finding.Severity)
		}
		for _, phrase := range []string{"Legacy impersonation", "Constrained impersonation", "resourceNames"} {
			if !strings.Contains(finding.Description+" "+finding.Recommendation, phrase) {
				t.Errorf("%s: finding text should explain %q", finding.Asset, phrase)
			}
		}
		rules, ok := finding.Evidence["matching_rules"].([]map[string]any)
		if !ok || len(rules) == 0 {
			t.Errorf("%s: expected matching rule evidence, got %T", finding.Asset, finding.Evidence["matching_rules"])
		}
		if subjects, ok := finding.Evidence["subjects"].([]map[string]any); !ok || len(subjects) == 0 {
			t.Errorf("%s: expected subject evidence, got %T", finding.Asset, finding.Evidence["subjects"])
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 dangerous-verb binding findings, got %d", count)
	}
	for asset, found := range expected {
		if !found {
			t.Errorf("missing K8S018 finding for %q", asset)
		}
	}
}

func TestCheckKubernetesRBACDangerousVerbsRecognizesWildcardVerb(t *testing.T) {
	k8s := &k8sinventory.Inventory{
		CollectionStatus: kubernetesCollectionStatus(),
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "wildcard-role",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"*"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles"}},
					{Verbs: []string{"*"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}},
					{Verbs: []string{"*"}, APIGroups: []string{""}, Resources: []string{"users"}},
					{Verbs: []string{"*"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"userextras"}},
					{Verbs: []string{"*"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:     "wildcard-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "wildcard-role"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	var finding *Finding
	for i := range report.Findings {
		if report.Findings[i].ID == "K8S018" && report.Findings[i].Status == StatusWarning {
			if finding != nil {
				t.Fatal("expected one K8S018 finding for the binding")
			}
			finding = &report.Findings[i]
		}
	}
	if finding == nil {
		t.Fatal("expected K8S018 finding for wildcard dangerous verbs")
	}
	if finding.Severity != "high" {
		t.Errorf("expected high severity, got %q", finding.Severity)
	}

	rules, ok := finding.Evidence["matching_rules"].([]map[string]any)
	if !ok {
		t.Fatalf("expected matching rule evidence, got %T", finding.Evidence["matching_rules"])
	}
	if len(rules) != 4 {
		t.Fatalf("expected 4 matching dangerous rules (excluding unrelated deployments), got %d", len(rules))
	}

	expected := [][]string{
		{"bind", "escalate"},
		{"bind", "escalate"},
		{"impersonate"},
		{"impersonate:user-info"},
	}
	for i, rule := range rules {
		if verbs, ok := rule["verbs"].([]string); !ok || len(verbs) != 1 || verbs[0] != "*" {
			t.Errorf("matching rule %d: expected original wildcard verbs evidence, got %#v", i, rule["verbs"])
		}
		dangerous, ok := rule["dangerous_verbs"].([]string)
		if !ok {
			t.Errorf("matching rule %d: expected dangerous verb evidence, got %T", i, rule["dangerous_verbs"])
			continue
		}
		if strings.Join(dangerous, ",") != strings.Join(expected[i], ",") {
			t.Errorf("matching rule %d: expected dangerous verbs %v, got %v", i, expected[i], dangerous)
		}
	}
}

func TestCheckKubernetesRBACDangerousVerbsWithPartialCollection(t *testing.T) {
	status := kubernetesCollectionStatus()
	status["roles"] = k8sinventory.CollectionResult{
		Status: k8sinventory.CollectionFailed,
		Error:  "simulated Role API failure",
	}

	k8s := &k8sinventory.Inventory{
		CollectionStatus: status,
		ClusterRoles: []k8sinventory.ClusterRole{
			{
				Name: "available-impersonator",
				Rules: []k8sinventory.RBACPolicyRule{
					{Verbs: []string{"impersonate"}, APIGroups: []string{""}, Resources: []string{"users"}},
				},
			},
		},
		ClusterRoleBindings: []k8sinventory.ClusterRoleBinding{
			{
				Name:     "available-impersonation-binding",
				RoleRef:  k8sinventory.RBACRoleRef{Kind: "ClusterRole", Name: "available-impersonator"},
				Subjects: []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
			},
		},
	}

	report := NewReport()
	checkKubernetesRBACSecurity(&report, k8s)

	found := false
	for _, finding := range report.Findings {
		if finding.ID == "K8S018" && finding.Status == StatusWarning &&
			finding.Asset == "cluster/available-impersonation-binding" {
			found = true
		}
		if finding.ID == "K8S018" && finding.Status == StatusPass {
			t.Error("must not report K8S018 pass when RBAC collection is incomplete")
		}
	}
	if !found {
		t.Error("expected available dangerous-verb finding despite partial collection")
	}
	if len(report.Coverage) != 1 || report.Coverage[0].Status != CoveragePartial {
		t.Errorf("expected partial RBAC coverage, got %+v", report.Coverage)
	}
}

func TestKubernetesRBACBroadWildcardDimensions(t *testing.T) {
	tests := []struct {
		name string
		rule k8sinventory.RBACPolicyRule
		want map[string][]string
	}{
		{
			name: "scoped discovery URL patterns are not unrestricted wildcards",
			rule: k8sinventory.RBACPolicyRule{
				Verbs:           []string{"get"},
				NonResourceURLs: []string{"/api/*", "/apis/*"},
			},
			want: map[string][]string{},
		},
		{
			name: "exact non-resource URL wildcard remains detectable",
			rule: k8sinventory.RBACPolicyRule{
				Verbs:           []string{"get"},
				NonResourceURLs: []string{"*"},
			},
			want: map[string][]string{"non_resource_urls": {"*"}},
		},
		{
			name: "resource wildcard remains detectable",
			rule: k8sinventory.RBACPolicyRule{
				Verbs:     []string{"get"},
				APIGroups: []string{"apps"},
				Resources: []string{"*"},
			},
			want: map[string][]string{"resources": {"*"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesRBACBroadWildcardDimensions(tt.rule)
			if len(got) != len(tt.want) {
				t.Fatalf("expected dimensions %#v, got %#v", tt.want, got)
			}
			for dimension, expected := range tt.want {
				actual, ok := got[dimension]
				if !ok || strings.Join(actual, ",") != strings.Join(expected, ",") {
					t.Errorf("dimension %q: expected %v, got %v", dimension, expected, actual)
				}
			}
		})
	}
}

func TestKubernetesRBACDangerousVerbsImpersonationModes(t *testing.T) {
	tests := []struct {
		name string
		rule k8sinventory.RBACPolicyRule
		want []string
	}{
		{
			name: "legacy user impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{""}, Resources: []string{"users"}},
			want: []string{"impersonate"},
		},
		{
			name: "legacy group impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{""}, Resources: []string{"groups"}},
			want: []string{"impersonate"},
		},
		{
			name: "legacy service account impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{""}, Resources: []string{"serviceaccounts"}},
			want: []string{"impersonate"},
		},
		{
			name: "legacy user extra subresource impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"userextras/scopes"}},
			want: []string{"impersonate"},
		},
		{
			name: "legacy UID impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"uids"}},
			want: []string{"impersonate"},
		},
		{
			name: "user-info constrained impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate:user-info"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"users", "groups", "uids", "userextras"}, ResourceNames: []string{"alice"}},
			want: []string{"impersonate:user-info"},
		},
		{
			name: "service account constrained impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate:serviceaccount"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"serviceaccounts"}, ResourceNames: []string{"build-bot"}},
			want: []string{"impersonate:serviceaccount"},
		},
		{
			name: "arbitrary node constrained impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate:arbitrary-node"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"nodes"}, ResourceNames: []string{"worker-1"}},
			want: []string{"impersonate:arbitrary-node"},
		},
		{
			name: "associated node constrained impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate:associated-node"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"nodes"}},
			want: []string{"impersonate:associated-node"},
		},
		{
			name: "wildcard verbs include both node identity modes",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"*"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"nodes"}},
			want: []string{"impersonate:arbitrary-node", "impersonate:associated-node"},
		},
		{
			name: "action-only user-info permission is not identity impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate-on:user-info:get"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"users"}},
		},
		{
			name: "action-only service account permission is not identity impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate-on:serviceaccount:create"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
		},
		{
			name: "action-only node permission is not identity impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate-on:arbitrary-node:get"}, APIGroups: []string{""}, Resources: []string{"pods"}},
		},
		{
			name: "userextras parent resource alone is not legacy extra-field impersonation",
			rule: k8sinventory.RBACPolicyRule{Verbs: []string{"impersonate"}, APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"userextras"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesRBACDangerousVerbsForRule(tt.rule)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("expected dangerous verbs %v, got %v", tt.want, got)
			}
		})
	}
}

func TestCheckKubernetesRBACWildcardPreservesIndependentObjectProvenance(t *testing.T) {
	bootstrapLabels := map[string]string{
		kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue,
	}
	customLabels := map[string]string{"app": "customer-managed"}

	tests := []struct {
		name             string
		namespace        string
		roleLabels       map[string]string
		roleMetadata     bool
		bindingLabels    map[string]string
		bindingMetadata  bool
		wantRoleClass    string
		wantBindingClass string
	}{
		{
			name:             "bootstrap role with customer binding",
			namespace:        "production",
			roleLabels:       bootstrapLabels,
			roleMetadata:     true,
			bindingLabels:    customLabels,
			bindingMetadata:  true,
			wantRoleClass:    "bootstrap_managed",
			wantBindingClass: "not_bootstrap_marked",
		},
		{
			name:             "customer role with bootstrap binding",
			namespace:        "production",
			roleLabels:       customLabels,
			roleMetadata:     true,
			bindingLabels:    bootstrapLabels,
			bindingMetadata:  true,
			wantRoleClass:    "not_bootstrap_marked",
			wantBindingClass: "bootstrap_managed",
		},
		{
			name:             "customer role and binding",
			namespace:        "production",
			roleLabels:       customLabels,
			roleMetadata:     true,
			bindingLabels:    customLabels,
			bindingMetadata:  true,
			wantRoleClass:    "not_bootstrap_marked",
			wantBindingClass: "not_bootstrap_marked",
		},
		{
			name:             "metadata unavailable for both objects",
			namespace:        "production",
			roleMetadata:     false,
			bindingMetadata:  false,
			wantRoleClass:    "metadata_unavailable",
			wantBindingClass: "metadata_unavailable",
		},
		{
			name:             "system namespace alone is not bootstrap provenance",
			namespace:        "kube-system",
			roleLabels:       customLabels,
			roleMetadata:     true,
			bindingLabels:    customLabels,
			bindingMetadata:  true,
			wantRoleClass:    "not_bootstrap_marked",
			wantBindingClass: "not_bootstrap_marked",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8s := &k8sinventory.Inventory{
				CollectionStatus: kubernetesCollectionStatus(),
				Roles: []k8sinventory.Role{
					{
						Name:              "wildcard-role",
						Namespace:         tt.namespace,
						Labels:            tt.roleLabels,
						MetadataCollected: tt.roleMetadata,
						Rules: []k8sinventory.RBACPolicyRule{
							{Verbs: []string{"*"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
						},
					},
				},
				RoleBindings: []k8sinventory.RoleBinding{
					{
						Name:              "test-binding",
						Namespace:         tt.namespace,
						RoleRef:           k8sinventory.RBACRoleRef{Kind: "Role", Name: "wildcard-role"},
						Subjects:          []k8sinventory.RBACSubject{{Kind: "User", Name: "alice"}},
						Labels:            tt.bindingLabels,
						MetadataCollected: tt.bindingMetadata,
					},
				},
			}

			report := NewReport()
			checkKubernetesRBACSecurity(&report, k8s)

			var finding *Finding
			for i := range report.Findings {
				if report.Findings[i].ID == "K8S016" &&
					report.Findings[i].Asset == tt.namespace+"/test-binding" {
					finding = &report.Findings[i]
					break
				}
			}
			if finding == nil {
				t.Fatal("expected K8S016 wildcard finding; provenance must not suppress exposure")
			}
			if finding.Status != StatusWarning || finding.Severity != "high" {
				t.Errorf("wildcard finding status/severity = %q/%q, want warning/high",
					finding.Status, finding.Severity)
			}

			assertClass := func(key, want string) {
				t.Helper()
				metadata, ok := finding.Evidence[key].(map[string]any)
				if !ok {
					t.Fatalf("expected %s evidence map, got %T", key, finding.Evidence[key])
				}
				if got := metadata["classification"]; got != want {
					t.Errorf("%s classification = %v, want %q", key, got, want)
				}
				wantStatus := "collected"
				if want == "metadata_unavailable" {
					wantStatus = "metadata_unavailable"
				}
				if got := metadata["metadata_status"]; got != wantStatus {
					t.Errorf("%s metadata_status = %v, want %q", key, got, wantStatus)
				}
			}

			assertClass("role_metadata", tt.wantRoleClass)
			assertClass("binding_metadata", tt.wantBindingClass)
		})
	}
}
