package checks

import (
	"fmt"
	"strings"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func checkKubernetesRBACSecurity(report *Report, k8s *k8sinventory.Inventory) {
	resources := []string{
		"roles",
		"cluster_roles",
		"role_bindings",
		"cluster_role_bindings",
	}

	unavailable := make([]string, 0)
	for _, resource := range resources {
		if !kubernetesResourceCollected(k8s, resource) {
			unavailable = append(unavailable, resource)
		}
	}

	resourceCount := len(k8s.Roles) +
		len(k8s.ClusterRoles) +
		len(k8s.RoleBindings) +
		len(k8s.ClusterRoleBindings)

	findings := 0
	unresolved := 0

	if kubernetesResourceCollected(k8s, "role_bindings") {
		for _, binding := range k8s.RoleBindings {
			if len(binding.Subjects) == 0 {
				continue
			}

			var rules []k8sinventory.RBACPolicyRule
			switch binding.RoleRef.Kind {
			case "Role":
				if !kubernetesResourceCollected(k8s, "roles") {
					unresolved++
					continue
				}
				for _, role := range k8s.Roles {
					if role.Name == binding.RoleRef.Name &&
						role.Namespace == binding.Namespace {
						rules = role.Rules
						goto roleBindingResolved
					}
				}
				unresolved++
				continue

			case "ClusterRole":
				if !kubernetesResourceCollected(k8s, "cluster_roles") {
					unresolved++
					continue
				}
				for _, role := range k8s.ClusterRoles {
					if role.Name == binding.RoleRef.Name {
						rules = role.Rules
						goto roleBindingResolved
					}
				}
				unresolved++
				continue

			default:
				unresolved++
				continue
			}

		roleBindingResolved:
			if addKubernetesRBACWildcardFinding(
				report,
				"RoleBinding",
				binding.Name,
				binding.Namespace,
				binding.RoleRef,
				binding.Subjects,
				kubernetesRBACObjectClassification(binding.Labels, binding.Annotations, binding.MetadataCollected),
				kubernetesRBACRoleObjectClassification(k8s, binding.RoleRef, binding.Namespace),
				rules,
			) {
				findings++
			}
		}
	}

	if kubernetesResourceCollected(k8s, "cluster_role_bindings") {
		for _, binding := range k8s.ClusterRoleBindings {
			if len(binding.Subjects) == 0 {
				continue
			}

			if binding.RoleRef.Kind != "ClusterRole" {
				unresolved++
				continue
			}

			if !kubernetesResourceCollected(k8s, "cluster_roles") {
				unresolved++
				continue
			}

			var rules []k8sinventory.RBACPolicyRule
			resolved := false
			for _, role := range k8s.ClusterRoles {
				if role.Name == binding.RoleRef.Name {
					rules = role.Rules
					resolved = true
					break
				}
			}

			if !resolved {
				unresolved++
				continue
			}

			if addKubernetesRBACWildcardFinding(
				report,
				"ClusterRoleBinding",
				binding.Name,
				"",
				binding.RoleRef,
				binding.Subjects,
				kubernetesRBACObjectClassification(binding.Labels, binding.Annotations, binding.MetadataCollected),
				kubernetesRBACRoleObjectClassification(k8s, binding.RoleRef, ""),
				rules,
			) {
				findings++
			}
		}
	}

	checkKubernetesRBACClusterAdminBindings(report, k8s)
	dangerousVerbFindings := checkKubernetesRBACDangerousVerbs(report, k8s)

	coverage := CoverageCompleted
	message := "RBAC permissions were assessed for all collected Roles, ClusterRoles, and bindings."

	if len(unavailable) > 0 || unresolved > 0 {
		coverage = CoveragePartial
		message = fmt.Sprintf(
			"RBAC assessment is incomplete. Unavailable collections: %v. Unresolved role references: %d. Findings cover only successfully resolved bindings.",
			unavailable,
			unresolved,
		)
	}

	report.AddCoverage(Coverage{
		Provider:      "kubernetes",
		Category:      "rbac_security",
		Status:        coverage,
		ResourceCount: int64(resourceCount),
		Message:       message,
	})

	if dangerousVerbFindings == 0 && coverage == CoverageCompleted {
		report.Add(Finding{
			ID:          "K8S018",
			Category:    "kubernetes",
			Asset:       "cluster RBAC",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "No dangerous RBAC verbs were found in bound Roles or ClusterRoles.",
			Description: "The auditor inspected effective permissions granted through RoleBindings and ClusterRoleBindings.",
		})
	}

	if findings == 0 && coverage == CoverageCompleted {
		report.Add(Finding{
			ID:          "K8S016",
			Category:    "kubernetes",
			Asset:       "cluster RBAC",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "No wildcard RBAC permissions were found in bound Roles or ClusterRoles.",
			Description: "The auditor inspected permissions granted through RoleBindings and ClusterRoleBindings.",
			Evidence: map[string]any{
				"roles_checked":                 len(k8s.Roles),
				"cluster_roles_checked":         len(k8s.ClusterRoles),
				"role_bindings_checked":         len(k8s.RoleBindings),
				"cluster_role_bindings_checked": len(k8s.ClusterRoleBindings),
			},
		})
	}
}

func checkKubernetesRBACClusterAdminBindings(
	report *Report,
	k8s *k8sinventory.Inventory,
) {
	if kubernetesResourceCollected(k8s, "role_bindings") {
		for _, binding := range k8s.RoleBindings {
			if binding.RoleRef.Kind != "ClusterRole" ||
				binding.RoleRef.Name != "cluster-admin" ||
				len(binding.Subjects) == 0 {
				continue
			}

			addKubernetesRBACClusterAdminFinding(
				report,
				"RoleBinding",
				binding.Name,
				binding.Namespace,
				binding.Subjects,
			)
		}
	}

	if kubernetesResourceCollected(k8s, "cluster_role_bindings") {
		for _, binding := range k8s.ClusterRoleBindings {
			if binding.RoleRef.Kind != "ClusterRole" ||
				binding.RoleRef.Name != "cluster-admin" ||
				len(binding.Subjects) == 0 {
				continue
			}

			addKubernetesRBACClusterAdminFinding(
				report,
				"ClusterRoleBinding",
				binding.Name,
				"",
				binding.Subjects,
			)
		}
	}
}

func addKubernetesRBACClusterAdminFinding(
	report *Report,
	bindingKind string,
	bindingName string,
	namespace string,
	subjects []k8sinventory.RBACSubject,
) {
	scope := "cluster"
	asset := "cluster/" + bindingName
	if namespace != "" {
		scope = "namespace"
		asset = namespace + "/" + bindingName
	}

	subjectEvidence := make([]map[string]any, 0, len(subjects))
	for _, subject := range subjects {
		subjectEvidence = append(subjectEvidence, map[string]any{
			"kind":      subject.Kind,
			"api_group": subject.APIGroup,
			"name":      subject.Name,
			"namespace": subject.Namespace,
		})
	}

	report.Add(Finding{
		ID:       "K8S017",
		Category: "kubernetes",
		Asset:    asset,
		Status:   StatusWarning,
		Severity: "high",
		Message: fmt.Sprintf(
			"%s %s grants cluster-admin permissions to %d subject(s) at %s scope.",
			bindingKind,
			asset,
			len(subjects),
			scope,
		),
		Description:    "The built-in cluster-admin ClusterRole grants unrestricted administrative permissions. A RoleBinding limits those permissions to its namespace, while a ClusterRoleBinding grants them across the cluster.",
		Recommendation: "Review every subject receiving cluster-admin access. Remove unnecessary bindings and grant narrower roles with least-privilege permissions.",
		Evidence: map[string]any{
			"binding_kind":  bindingKind,
			"binding_name":  bindingName,
			"binding_scope": scope,
			"namespace":     namespace,
			"role_kind":     "ClusterRole",
			"role_name":     "cluster-admin",
			"subjects":      subjectEvidence,
		},
	})
}

func addKubernetesRBACWildcardFinding(
	report *Report,
	bindingKind string,
	bindingName string,
	namespace string,
	roleRef k8sinventory.RBACRoleRef,
	subjects []k8sinventory.RBACSubject,
	bindingMetadata map[string]any,
	roleMetadata map[string]any,
	rules []k8sinventory.RBACPolicyRule,
) bool {
	matchingRules := make([]map[string]any, 0)

	for index, rule := range rules {
		dimensions := kubernetesRBACBroadWildcardDimensions(rule)
		if len(dimensions) == 0 {
			continue
		}

		matchingRules = append(matchingRules, map[string]any{
			"rule_index": index,
			"wildcards":  dimensions,
		})
	}

	if len(matchingRules) == 0 {
		return false
	}

	subjectEvidence := make([]map[string]any, 0, len(subjects))
	for _, subject := range subjects {
		subjectEvidence = append(subjectEvidence, map[string]any{
			"kind":      subject.Kind,
			"api_group": subject.APIGroup,
			"name":      subject.Name,
			"namespace": subject.Namespace,
		})
	}

	scope := "cluster"
	asset := "cluster/" + bindingName
	if namespace != "" {
		scope = "namespace"
		asset = namespace + "/" + bindingName
	}

	report.Add(Finding{
		ID:       "K8S016",
		Category: "kubernetes",
		Asset:    asset,
		Status:   StatusWarning,
		Severity: "high",
		Message: fmt.Sprintf(
			"%s %s grants wildcard permissions through %s %q.",
			bindingKind,
			asset,
			roleRef.Kind,
			roleRef.Name,
		),
		Description:    "Unrestricted wildcards in verbs, API groups, or resources can grant principals broader access than intended. Scoped non-resource URL patterns are recorded separately and are not treated as unrestricted wildcards.",
		Recommendation: "Replace unrestricted wildcards in verbs, API groups, or resources with the minimum required permissions. Review every affected subject and binding; assess non-resource URL patterns according to their actual paths.",
		Evidence: map[string]any{
			"binding_kind":     bindingKind,
			"binding_name":     bindingName,
			"binding_scope":    scope,
			"namespace":        namespace,
			"role_kind":        roleRef.Kind,
			"role_name":        roleRef.Name,
			"subjects":         subjectEvidence,
			"binding_metadata": bindingMetadata,
			"role_metadata":    roleMetadata,
			"matching_rules":   matchingRules,
		},
	})

	return true
}

func kubernetesRBACBroadWildcardDimensions(rule k8sinventory.RBACPolicyRule) map[string][]string {
	dimensions := make(map[string][]string)
	addExactWildcards := func(name string, values []string) {
		for _, value := range values {
			if value == "*" {
				dimensions[name] = append(dimensions[name], value)
			}
		}
	}

	addExactWildcards("verbs", rule.Verbs)
	addExactWildcards("api_groups", rule.APIGroups)
	addExactWildcards("resources", rule.Resources)
	addExactWildcards("non_resource_urls", rule.NonResourceURLs)
	return dimensions
}

// kubernetesRBACWildcardDimensions also identifies scoped URL path patterns.
// Keep this broader view for checks that explicitly assess non-resource URL access.
func kubernetesRBACWildcardDimensions(rule k8sinventory.RBACPolicyRule) map[string][]string {
	dimensions := kubernetesRBACBroadWildcardDimensions(rule)
	for _, value := range rule.NonResourceURLs {
		if value != "*" && strings.Contains(value, "*") {
			dimensions["non_resource_urls"] = append(dimensions["non_resource_urls"], value)
		}
	}
	return dimensions
}

func checkKubernetesRBACDangerousVerbs(
	report *Report,
	k8s *k8sinventory.Inventory,
) int {
	findings := 0

	if kubernetesResourceCollected(k8s, "role_bindings") {
		for _, binding := range k8s.RoleBindings {
			if len(binding.Subjects) == 0 {
				continue
			}
			rules, ok := resolveKubernetesRoleBindingRules(k8s, binding.RoleRef, binding.Namespace)
			if !ok {
				continue
			}
			if addKubernetesRBACDangerousVerbFinding(
				report, "RoleBinding", binding.Name, binding.Namespace,
				binding.RoleRef, binding.Subjects, rules,
			) {
				findings++
			}
		}
	}

	if kubernetesResourceCollected(k8s, "cluster_role_bindings") {
		for _, binding := range k8s.ClusterRoleBindings {
			if len(binding.Subjects) == 0 || binding.RoleRef.Kind != "ClusterRole" {
				continue
			}
			rules, ok := resolveKubernetesRoleBindingRules(k8s, binding.RoleRef, "")
			if !ok {
				continue
			}
			if addKubernetesRBACDangerousVerbFinding(
				report, "ClusterRoleBinding", binding.Name, "",
				binding.RoleRef, binding.Subjects, rules,
			) {
				findings++
			}
		}
	}

	return findings
}

func resolveKubernetesRoleBindingRules(
	k8s *k8sinventory.Inventory,
	roleRef k8sinventory.RBACRoleRef,
	namespace string,
) ([]k8sinventory.RBACPolicyRule, bool) {
	switch roleRef.Kind {
	case "Role":
		if namespace == "" || !kubernetesResourceCollected(k8s, "roles") {
			return nil, false
		}
		for _, role := range k8s.Roles {
			if role.Name == roleRef.Name && role.Namespace == namespace {
				return role.Rules, true
			}
		}
	case "ClusterRole":
		if !kubernetesResourceCollected(k8s, "cluster_roles") {
			return nil, false
		}
		for _, role := range k8s.ClusterRoles {
			if role.Name == roleRef.Name {
				return role.Rules, true
			}
		}
	}
	return nil, false
}

func addKubernetesRBACDangerousVerbFinding(
	report *Report,
	bindingKind string,
	bindingName string,
	namespace string,
	roleRef k8sinventory.RBACRoleRef,
	subjects []k8sinventory.RBACSubject,
	rules []k8sinventory.RBACPolicyRule,
) bool {
	matchingRules := make([]map[string]any, 0)

	for index, rule := range rules {
		dangerous := kubernetesRBACDangerousVerbsForRule(rule)
		if len(dangerous) == 0 {
			continue
		}
		matchingRules = append(matchingRules, map[string]any{
			"rule_index":      index,
			"dangerous_verbs": dangerous,
			"api_groups":      rule.APIGroups,
			"resources":       rule.Resources,
			"resource_names":  rule.ResourceNames,
		})
	}
	if len(matchingRules) == 0 {
		return false
	}

	subjectEvidence := make([]map[string]any, 0, len(subjects))
	for _, subject := range subjects {
		subjectEvidence = append(subjectEvidence, map[string]any{
			"kind":      subject.Kind,
			"api_group": subject.APIGroup,
			"name":      subject.Name,
			"namespace": subject.Namespace,
		})
	}

	scope := "cluster"
	asset := "cluster/" + bindingName
	if namespace != "" {
		scope = "namespace"
		asset = namespace + "/" + bindingName
	}

	report.Add(Finding{
		ID:       "K8S018",
		Category: "kubernetes",
		Asset:    asset,
		Status:   StatusWarning,
		Severity: "high",
		Message: fmt.Sprintf(
			"%s %s grants dangerous RBAC verbs through %s %q.",
			bindingKind, asset, roleRef.Kind, roleRef.Name,
		),
		Description:    "The bind and escalate verbs can enable privilege escalation through RBAC role management. The impersonate verb allows a principal to act as another user, group, or ServiceAccount.",
		Recommendation: "Remove unnecessary bind, escalate, and impersonate permissions. Restrict role-management permissions to trusted administrators and limit impersonation to explicitly approved identities.",
		Evidence: map[string]any{
			"binding_kind":   bindingKind,
			"binding_name":   bindingName,
			"binding_scope":  scope,
			"namespace":      namespace,
			"role_kind":      roleRef.Kind,
			"role_name":      roleRef.Name,
			"subjects":       subjectEvidence,
			"matching_rules": matchingRules,
		},
	})
	return true
}

func kubernetesRBACDangerousVerbsForRule(
	rule k8sinventory.RBACPolicyRule,
) []string {
	has := func(values []string, target string) bool {
		for _, value := range values {
			if value == target || value == "*" {
				return true
			}
		}
		return false
	}
	hasExactVerb := func(target string) bool {
		for _, verb := range rule.Verbs {
			if verb == target {
				return true
			}
		}
		return false
	}

	dangerous := make([]string, 0, 3)

	rbacAPI := has(rule.APIGroups, "rbac.authorization.k8s.io")
	if rbacAPI && (has(rule.Resources, "roles") || has(rule.Resources, "clusterroles")) {
		if hasExactVerb("bind") {
			dangerous = append(dangerous, "bind")
		}
		if hasExactVerb("escalate") {
			dangerous = append(dangerous, "escalate")
		}
	}

	coreIdentity := has(rule.APIGroups, "")
	extraIdentity := has(rule.APIGroups, "authentication.k8s.io")
	impersonationResource := (coreIdentity &&
		(has(rule.Resources, "users") ||
			has(rule.Resources, "groups") ||
			has(rule.Resources, "serviceaccounts"))) ||
		(extraIdentity && has(rule.Resources, "userextras"))

	if impersonationResource && hasExactVerb("impersonate") {
		dangerous = append(dangerous, "impersonate")
	}

	return dangerous
}
