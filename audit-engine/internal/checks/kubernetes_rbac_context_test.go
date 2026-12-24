package checks

import (
	"strings"
	"testing"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func TestKubernetesRBACContextAssessmentProvenance(t *testing.T) {
	bootstrap := map[string]any{"classification": "bootstrap_managed"}
	nonBootstrap := map[string]any{"classification": "not_bootstrap_marked"}
	unavailable := map[string]any{"classification": "metadata_unavailable"}
	rules := []k8sinventory.RBACPolicyRule{{Verbs: []string{"get"}, Resources: []string{"pods"}}}

	tests := []struct {
		name             string
		bindingMetadata  map[string]any
		roleMetadata     map[string]any
		wantRelationship string
		wantPermission   string
	}{
		{"both bootstrap managed", bootstrap, bootstrap, "both_bootstrap_managed", "bootstrap_provenance_unverified"},
		{"bootstrap role and non-bootstrap binding", nonBootstrap, bootstrap, "mixed_provenance", "mixed_provenance"},
		{"non-bootstrap role and bootstrap binding", bootstrap, nonBootstrap, "mixed_provenance", "mixed_provenance"},
		{"neither bootstrap marked", nonBootstrap, nonBootstrap, "both_not_bootstrap_marked", "non_bootstrap_marked"},
		{"binding metadata unavailable", unavailable, bootstrap, "incomplete_provenance", "unknown"},
		{"role metadata unavailable", bootstrap, unavailable, "incomplete_provenance", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesRBACContextAssessment(
				tt.bindingMetadata, tt.roleMetadata, "ClusterRoleBinding", nil, true, rules,
			)
			if got["provenance_relationship"] != tt.wantRelationship {
				t.Errorf("provenance_relationship = %v, want %s", got["provenance_relationship"], tt.wantRelationship)
			}
			if got["permission_context"] != tt.wantPermission {
				t.Errorf("permission_context = %v, want %s", got["permission_context"], tt.wantPermission)
			}
			if got["review_required"] != true {
				t.Errorf("review_required = %v, want true", got["review_required"])
			}
		})
	}
}

func TestKubernetesRBACContextAssessmentRoleResolution(t *testing.T) {
	metadata := map[string]any{"classification": "bootstrap_managed"}

	tests := []struct {
		name           string
		roleResolved   bool
		rules          []k8sinventory.RBACPolicyRule
		wantResolution string
		wantPermission string
	}{
		{"unresolved role", false, nil, "unresolved", "unknown"},
		{"resolved role without rules", true, nil, "resolved_no_rules", "no_declared_rules"},
		{"resolved role with rules", true, []k8sinventory.RBACPolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}}}, "resolved_with_rules", "bootstrap_provenance_unverified"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesRBACContextAssessment(metadata, metadata, "ClusterRoleBinding", nil, tt.roleResolved, tt.rules)
			if got["role_resolution"] != tt.wantResolution {
				t.Errorf("role_resolution = %v, want %s", got["role_resolution"], tt.wantResolution)
			}
			if got["permission_context"] != tt.wantPermission {
				t.Errorf("permission_context = %v, want %s", got["permission_context"], tt.wantPermission)
			}
			if got["effective_rule_count"] != len(tt.rules) {
				t.Errorf("effective_rule_count = %v, want %d", got["effective_rule_count"], len(tt.rules))
			}
		})
	}
}

func TestKubernetesRBACContextAssessmentIdentifiesSystemMasters(t *testing.T) {
	metadata := map[string]any{"classification": "bootstrap_managed"}
	subjects := []k8sinventory.RBACSubject{
		{Kind: "Group", Name: "system:masters"},
		{Kind: "ServiceAccount", Namespace: "default", Name: "app"},
	}
	rules := []k8sinventory.RBACPolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}}}

	got := kubernetesRBACContextAssessment(metadata, metadata, "ClusterRoleBinding", subjects, true, rules)
	if got["system_masters_subject_count"] != 1 {
		t.Fatalf("system_masters_subject_count = %v, want 1", got["system_masters_subject_count"])
	}
	matches, ok := got["system_masters_subjects"].([]map[string]string)
	if !ok || len(matches) != 1 || matches[0]["name"] != "system:masters" {
		t.Fatalf("system_masters_subjects = %#v, want only Group system:masters", got["system_masters_subjects"])
	}
	if got["system_masters_is_privileged_group"] != true {
		t.Errorf("system_masters_is_privileged_group = %v, want true", got["system_masters_is_privileged_group"])
	}
	interpretation, ok := got["risk_interpretation"].(string)
	if !ok || !strings.Contains(interpretation, "privileged Kubernetes administrative group") {
		t.Errorf("risk_interpretation should explain system:masters privilege, got %v", got["risk_interpretation"])
	}
	if !ok || !strings.Contains(interpretation, "not automatically safe") {
		t.Errorf("risk_interpretation should reject automatic bootstrap safety assumptions, got %v", got["risk_interpretation"])
	}
}
