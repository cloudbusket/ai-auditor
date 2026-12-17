package checks

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestGCP002ExplanationValidityWindow(t *testing.T) {
	now := time.Now().UTC()

	tests := []struct {
		name        string
		validAfter  string
		validBefore string
		want        bool
	}{
		{
			name: "no validity boundaries",
			want: true,
		},
		{
			name:        "currently valid",
			validAfter:  now.Add(-time.Hour).Format(time.RFC3339),
			validBefore: now.Add(time.Hour).Format(time.RFC3339),
			want:        true,
		},
		{
			name:        "expired",
			validAfter:  now.Add(-2 * time.Hour).Format(time.RFC3339),
			validBefore: now.Add(-time.Hour).Format(time.RFC3339),
			want:        false,
		},
		{
			name:       "not yet valid",
			validAfter: now.Add(time.Hour).Format(time.RFC3339),
			want:       false,
		},
		{
			name:       "malformed start",
			validAfter: "not-a-timestamp",
			want:       false,
		},
		{
			name:        "malformed end",
			validBefore: "not-a-timestamp",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := Finding{
				ID:     "GCP002",
				Status: StatusWarning,
				Evidence: map[string]any{
					"key_name":          "test-key",
					"disabled":          false,
					"valid_after_time":  tt.validAfter,
					"valid_before_time": tt.validBefore,
				},
			}

			got := generatedExplanation(finding) != nil
			if got != tt.want {
				t.Fatalf("generatedExplanation() != nil = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestK8S007ExplanationRequiresServiceType(t *testing.T) {
	baseEvidence := map[string]any{
		"exposure_reasons": []string{"LoadBalancer"},
	}

	tests := []struct {
		name     string
		evidence map[string]any
		want     bool
	}{
		{
			name:     "missing service type",
			evidence: baseEvidence,
			want:     false,
		},
		{
			name: "service type present",
			evidence: map[string]any{
				"exposure_reasons": []string{"LoadBalancer"},
				"type":             "LoadBalancer",
			},
			want: true,
		},
		{
			name: "missing exposure reasons",
			evidence: map[string]any{
				"type": "LoadBalancer",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := Finding{
				ID:       "K8S007",
				Status:   StatusWarning,
				Evidence: tt.evidence,
			}

			got := generatedExplanation(finding) != nil
			if got != tt.want {
				t.Fatalf("generatedExplanation() != nil = %v, want %v", got, tt.want)
			}
		})
	}
}

func k8s019TestFinding(reasons []string, bindingKind, bindingName, roleKind, roleName, scope, namespace, tokenExposure string) Finding {
	reasonMap := make(map[string]bool)
	for _, reason := range reasons {
		reasonMap[reason] = true
	}

	privilege := map[string]any{
		"type":           "rbac_rule",
		"reasons":        reasons,
		"binding_kind":   bindingKind,
		"binding_name":   bindingName,
		"role_kind":      roleKind,
		"role_name":      roleName,
		"scope":          scope,
		"namespace":      namespace,
		"verbs":          []string{"get"},
		"api_groups":     []string{""},
		"resources":      []string{"pods"},
		"resource_names": []string{},
	}
	if reasonMap["cluster_wide_unrestricted_access"] {
		privilege["verbs"] = []string{"*"}
		privilege["api_groups"] = []string{"*"}
		privilege["resources"] = []string{"*"}
	}

	binding := map[string]any{
		"binding_kind": bindingKind,
		"binding_name": bindingName,
		"role_kind":    roleKind,
		"role_name":    roleName,
		"scope":        scope,
		"namespace":    namespace,
	}

	return Finding{
		ID:       "K8S019",
		Status:   StatusWarning,
		Severity: "high",
		Asset:    "production/controller",
		Evidence: map[string]any{
			"privilege_reasons": reasonMap,
			"token_exposure":    tokenExposure,
			"bindings":          []map[string]any{binding},
			"privileges":        []map[string]any{privilege},
		},
	}
}

func TestK8S019ExplanationClusterWideUnrestrictedGrant(t *testing.T) {
	finding := k8s019TestFinding(
		[]string{"wildcard_permissions", "cluster_wide_unrestricted_access"},
		"ClusterRoleBinding", "controller-admin",
		"ClusterRole", "custom-admin", "cluster", "", "unknown",
	)

	explanation := generatedExplanation(finding)
	if explanation == nil {
		t.Fatal("expected explanation for evidenced unrestricted cluster-wide grant")
	}

	for _, expected := range []string{
		"unrestricted cluster-wide",
		"ClusterRoleBinding controller-admin",
		"ClusterRole custom-admin",
		"cluster-wide scope",
	} {
		if !strings.Contains(explanation.TechnicalExplanation, expected) &&
			!strings.Contains(explanation.WhyItMatters, expected) {
			t.Errorf("expected explanation to contain %q; got technical=%q why=%q",
				expected, explanation.TechnicalExplanation, explanation.WhyItMatters)
		}
	}
	if explanation.ImpactConfidence != "potential" {
		t.Fatalf("expected potential impact confidence, got %q", explanation.ImpactConfidence)
	}
}

func TestK8S019ExplanationNamespacedWildcardDoesNotClaimClusterWide(t *testing.T) {
	finding := k8s019TestFinding(
		[]string{"wildcard_permissions"},
		"RoleBinding", "app-admin",
		"Role", "app-role", "namespace", "production", "unknown",
	)

	explanation := generatedExplanation(finding)
	if explanation == nil {
		t.Fatal("expected explanation for namespaced wildcard grant")
	}
	if strings.Contains(explanation.WhyItMatters, "unrestricted cluster-wide") ||
		strings.Contains(explanation.TechnicalExplanation, "cluster-wide scope") {
		t.Fatalf("namespaced wildcard explanation incorrectly claims cluster-wide access: %#v", explanation)
	}
	if !strings.Contains(explanation.TechnicalExplanation, "namespace production") {
		t.Fatalf("expected namespace provenance, got %q", explanation.TechnicalExplanation)
	}
}

func TestK8S019ExplanationSensitivePermissions(t *testing.T) {
	reasons := []string{
		"read_secrets",
		"create_workloads",
		"interactive_pod_access",
		"dangerous_rbac_verbs",
	}
	finding := k8s019TestFinding(
		reasons, "RoleBinding", "app-access",
		"Role", "app-role", "namespace", "production", "unknown",
	)

	explanation := generatedExplanation(finding)
	if explanation == nil {
		t.Fatal("expected explanation for evidenced sensitive permissions")
	}
	for _, expected := range []string{
		"Secrets",
		"Workload-creation",
		"exec or attach",
		"Sensitive RBAC verbs",
	} {
		if !strings.Contains(explanation.BusinessImpact, expected) {
			t.Errorf("expected business impact to mention %q; got %q",
				expected, explanation.BusinessImpact)
		}
	}
}

func TestK8S019ExplanationTokenAutomountDoesNotChangeRBACGrant(t *testing.T) {
	enabled := k8s019TestFinding(
		[]string{"read_secrets"},
		"RoleBinding", "app-secrets",
		"Role", "secret-reader", "namespace", "production",
		"explicitly_enabled_on_observed_workload",
	)
	disabled := k8s019TestFinding(
		[]string{"read_secrets"},
		"RoleBinding", "app-secrets",
		"Role", "secret-reader", "namespace", "production",
		"disabled_on_observed_workloads",
	)

	first := generatedExplanation(enabled)
	second := generatedExplanation(disabled)
	if first == nil || second == nil {
		t.Fatal("expected explanations for both token settings")
	}
	if first.WhyItMatters != second.WhyItMatters ||
		first.TechnicalExplanation != second.TechnicalExplanation ||
		first.BusinessImpact != second.BusinessImpact {
		t.Fatal("token automount setting must not change the explanation of the RBAC grant")
	}
	if !strings.Contains(first.RemediationRationale, "does not revoke") {
		t.Fatalf("expected token remediation to distinguish automount from RBAC, got %q",
			first.RemediationRationale)
	}
}

func TestK8S019ExplanationInsufficientEvidenceReturnsNil(t *testing.T) {
	missingRuleEvidence := Finding{
		ID:     "K8S019",
		Status: StatusWarning,
		Evidence: map[string]any{
			"privilege_reasons": map[string]bool{"read_secrets": true},
		},
	}
	mismatchedReasons := k8s019TestFinding(
		[]string{"wildcard_permissions"},
		"RoleBinding", "app-access", "Role", "app-role",
		"namespace", "production", "unknown",
	)
	mismatchedReasons.Evidence["privilege_reasons"] = map[string]bool{
		"wildcard_permissions": true,
		"read_secrets":         true,
	}
	invalidClusterScope := k8s019TestFinding(
		[]string{"cluster_wide_unrestricted_access"},
		"RoleBinding", "app-access", "Role", "app-role",
		"namespace", "production", "unknown",
	)

	for name, finding := range map[string]Finding{
		"missing rule evidence":      missingRuleEvidence,
		"mismatched reason evidence": mismatchedReasons,
		"invalid cluster-wide scope": invalidClusterScope,
	} {
		t.Run(name, func(t *testing.T) {
			if explanation := generatedExplanation(finding); explanation != nil {
				t.Fatalf("expected nil explanation for insufficient evidence, got %#v", explanation)
			}
		})
	}
}

func TestK8S019ExplanationRequiresMatchingBindingEvidence(t *testing.T) {
	finding := k8s019TestFinding(
		[]string{"read_secrets"},
		"RoleBinding", "app-access",
		"Role", "app-role", "namespace", "production", "unknown",
	)
	bindings := finding.Evidence["bindings"].([]map[string]any)
	bindings[0]["binding_name"] = "different-binding"

	if explanation := generatedExplanation(finding); explanation != nil {
		t.Fatalf("expected nil explanation when binding provenance does not match, got %#v", explanation)
	}
}

func TestK8S019ExplanationValidatesUnrestrictedRuleDimensions(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
	}{
		{
			name: "missing wildcard verbs",
			change: func(rule map[string]any) {
				rule["verbs"] = []string{"get", "list"}
			},
		},
		{
			name: "missing wildcard api groups",
			change: func(rule map[string]any) {
				rule["api_groups"] = []string{""}
			},
		},
		{
			name: "missing wildcard resources",
			change: func(rule map[string]any) {
				rule["resources"] = []string{"pods"}
			},
		},
		{
			name: "resource names constrain the grant",
			change: func(rule map[string]any) {
				rule["resource_names"] = []string{"important"}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := k8s019TestFinding(
				[]string{"wildcard_permissions", "cluster_wide_unrestricted_access"},
				"ClusterRoleBinding", "controller-admin",
				"ClusterRole", "custom-admin", "cluster", "", "unknown",
			)
			rules := finding.Evidence["privileges"].([]map[string]any)
			tt.change(rules[0])

			if explanation := generatedExplanation(finding); explanation != nil {
				t.Fatalf("expected nil explanation for constrained or incomplete rule evidence, got %#v", explanation)
			}
		})
	}
}

func TestK8S019ExplanationSupportsJSONDecodedEvidence(t *testing.T) {
	finding := k8s019TestFinding(
		[]string{"read_secrets"},
		"RoleBinding", "app-access",
		"Role", "app-role", "namespace", "production", "unknown",
	)

	encoded, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	var decoded Finding
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal finding: %v", err)
	}

	if explanation := generatedExplanation(decoded); explanation == nil {
		t.Fatal("expected explanation from JSON-decoded evidence")
	}
}
