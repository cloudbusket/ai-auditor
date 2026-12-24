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

func resolveKubernetesRBACClusterAdminRole(
	k8s *k8sinventory.Inventory,
) ([]k8sinventory.RBACPolicyRule, map[string]any, bool) {
	roleRef := k8sinventory.RBACRoleRef{
		Kind: "ClusterRole",
		Name: "cluster-admin",
	}
	if k8s == nil || !kubernetesResourceCollected(k8s, "cluster_roles") {
		return nil, kubernetesRBACObjectClassification(nil, nil, false), false
	}

	for _, role := range k8s.ClusterRoles {
		if role.Name == roleRef.Name {
			metadata := kubernetesRBACObjectClassification(
				role.Labels,
				role.Annotations,
				role.MetadataCollected,
			)
			return role.Rules, metadata, true
		}
	}

	return nil, kubernetesRBACObjectClassification(nil, nil, false), false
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

			rules, roleMetadata, roleResolved := resolveKubernetesRBACClusterAdminRole(k8s)
			addKubernetesRBACClusterAdminFinding(
				report,
				"RoleBinding",
				binding.Name,
				binding.Namespace,
				binding.Subjects,
				kubernetesRBACObjectClassification(binding.Labels, binding.Annotations, binding.MetadataCollected),
				roleMetadata,
				roleResolved,
				rules,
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

			rules, roleMetadata, roleResolved := resolveKubernetesRBACClusterAdminRole(k8s)
			addKubernetesRBACClusterAdminFinding(
				report,
				"ClusterRoleBinding",
				binding.Name,
				"",
				binding.Subjects,
				kubernetesRBACObjectClassification(binding.Labels, binding.Annotations, binding.MetadataCollected),
				roleMetadata,
				roleResolved,
				rules,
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
	bindingMetadata map[string]any,
	roleMetadata map[string]any,
	roleResolved bool,
	rules []k8sinventory.RBACPolicyRule,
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

	roleResolution := "unresolved"
	roleRules := make([]map[string]any, 0, len(rules))
	if roleResolved {
		roleResolution = "resolved_with_rules"
		if len(rules) == 0 {
			roleResolution = "resolved_no_rules"
		}
	}
	for index, rule := range rules {
		roleRules = append(roleRules, map[string]any{
			"rule_index":        index,
			"verbs":             rule.Verbs,
			"api_groups":        rule.APIGroups,
			"resources":         rule.Resources,
			"resource_names":    rule.ResourceNames,
			"non_resource_urls": rule.NonResourceURLs,
		})
	}

	contextAssessment := kubernetesRBACContextAssessment(
		bindingMetadata,
		roleMetadata,
		bindingKind,
		subjects,
		roleResolved,
		rules,
	)

	message := fmt.Sprintf(
		"%s %s references the cluster-admin ClusterRole for %d subject(s) at %s scope; effective permissions are unverified.",
		bindingKind, asset, len(subjects), scope,
	)
	description := "The binding references the cluster-admin ClusterRole, but the referenced role could not be resolved from the collected inventory. Its effective permissions are therefore unverified. A RoleBinding limits a ClusterRole grant to its namespace; a ClusterRoleBinding grants it across the cluster."

	if roleResolved {
		if len(rules) == 0 {
			message = fmt.Sprintf(
				"%s %s references a collected cluster-admin ClusterRole with no declared rules for %d subject(s) at %s scope.",
				bindingKind, asset, len(subjects), scope,
			)
			description = "The referenced ClusterRole was collected but contains no declared policy rules. The binding remains present, but unrestricted effective permissions were not established by the collected role. A RoleBinding limits a ClusterRole grant to its namespace; a ClusterRoleBinding grants it across the cluster."
		} else {
			message = fmt.Sprintf(
				"%s %s references a cluster-admin ClusterRole with %d collected rule(s) for %d subject(s) at %s scope.",
				bindingKind, asset, len(rules), len(subjects), scope,
			)
			description = "The referenced ClusterRole was collected and its declared policy rules are included as evidence. Assess the actual verbs, API groups, resources, resource names, and non-resource URLs rather than assuming that the role name proves unrestricted access. A RoleBinding limits a ClusterRole grant to its namespace; a ClusterRoleBinding grants it across the cluster."
		}
	}

	report.Add(Finding{
		ID:             "K8S017",
		Category:       "kubernetes",
		Asset:          asset,
		Status:         StatusWarning,
		Severity:       "high",
		Message:        message,
		Description:    description,
		Recommendation: "Verify the referenced role's collected permissions and the binding scope. Review every subject receiving this grant, remove unnecessary bindings, and replace broad administrative access with narrower least-privilege roles where operationally appropriate. If role collection was incomplete, restore the required read permissions and rerun the assessment.",
		Evidence: map[string]any{
			"binding_kind":         bindingKind,
			"binding_name":         bindingName,
			"binding_scope":        scope,
			"namespace":            namespace,
			"role_kind":            "ClusterRole",
			"role_name":            "cluster-admin",
			"role_resolved":        roleResolved,
			"role_resolution":      roleResolution,
			"effective_rule_count": len(rules),
			"role_rules":           roleRules,
			"binding_metadata":     bindingMetadata,
			"role_metadata":        roleMetadata,
			"context_assessment":   contextAssessment,
			"subjects":             subjectEvidence,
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

	contextAssessment := kubernetesRBACContextAssessment(
		bindingMetadata,
		roleMetadata,
		bindingKind,
		subjects,
		true,
		rules,
	)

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
			"binding_kind":       bindingKind,
			"binding_name":       bindingName,
			"binding_scope":      scope,
			"namespace":          namespace,
			"role_kind":          roleRef.Kind,
			"role_name":          roleRef.Name,
			"subjects":           subjectEvidence,
			"binding_metadata":   bindingMetadata,
			"role_metadata":      roleMetadata,
			"context_assessment": contextAssessment,
			"matching_rules":     matchingRules,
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
				binding.RoleRef, binding.Subjects,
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
			if len(binding.Subjects) == 0 || binding.RoleRef.Kind != "ClusterRole" {
				continue
			}
			rules, ok := resolveKubernetesRoleBindingRules(k8s, binding.RoleRef, "")
			if !ok {
				continue
			}
			if addKubernetesRBACDangerousVerbFinding(
				report, "ClusterRoleBinding", binding.Name, "",
				binding.RoleRef, binding.Subjects,
				kubernetesRBACObjectClassification(binding.Labels, binding.Annotations, binding.MetadataCollected),
				kubernetesRBACRoleObjectClassification(k8s, binding.RoleRef, ""),
				rules,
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
	bindingMetadata map[string]any,
	roleMetadata map[string]any,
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
			"verbs":           rule.Verbs,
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

	contextAssessment := kubernetesRBACContextAssessment(
		bindingMetadata,
		roleMetadata,
		bindingKind,
		subjects,
		true,
		rules,
	)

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
		Description:    "The bind and escalate verbs can enable privilege escalation through RBAC role management. Legacy impersonation can allow a principal to act as another user, group, or ServiceAccount, or supply selected identity attributes. Constrained impersonation verbs can authorize specific user-info, ServiceAccount, or node identity modes. The effective scope depends on the granted API groups, resources, verbs, and any resourceNames restrictions.",
		Recommendation: "Review the binding subjects and each matching RBAC rule. Remove unnecessary bind and escalate permissions, restrict role-management privileges to trusted administrators, and limit impersonation to explicitly approved identity types and names. Preserve legitimate resourceNames restrictions and verify that remaining permissions match the intended operational need.",
		Evidence: map[string]any{
			"binding_kind":       bindingKind,
			"binding_name":       bindingName,
			"binding_scope":      scope,
			"namespace":          namespace,
			"role_kind":          roleRef.Kind,
			"role_name":          roleRef.Name,
			"subjects":           subjectEvidence,
			"binding_metadata":   bindingMetadata,
			"role_metadata":      roleMetadata,
			"context_assessment": contextAssessment,
			"matching_rules":     matchingRules,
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

	dangerous := make([]string, 0, 7)

	rbacAPI := has(rule.APIGroups, "rbac.authorization.k8s.io")
	if rbacAPI && (has(rule.Resources, "roles") || has(rule.Resources, "clusterroles")) {
		if has(rule.Verbs, "bind") {
			dangerous = append(dangerous, "bind")
		}
		if has(rule.Verbs, "escalate") {
			dangerous = append(dangerous, "escalate")
		}
	}

	authenticationAPI := has(rule.APIGroups, "authentication.k8s.io")
	coreIdentity := has(rule.APIGroups, "")

	// Legacy impersonation: core identities, authentication UIDs,
	// and named user-extra subresources.
	legacyCoreIdentity := coreIdentity &&
		(has(rule.Resources, "users") ||
			has(rule.Resources, "groups") ||
			has(rule.Resources, "serviceaccounts"))

	legacyAuthIdentity := has(rule.Resources, "uids")
	for _, resource := range rule.Resources {
		if strings.HasPrefix(resource, "userextras/") &&
			len(resource) > len("userextras/") {
			legacyAuthIdentity = true
			break
		}
	}

	if (legacyCoreIdentity || (authenticationAPI && legacyAuthIdentity)) &&
		has(rule.Verbs, "impersonate") {
		dangerous = append(dangerous, "impersonate")
	}

	// Kubernetes constrained identity impersonation.
	if authenticationAPI {
		if (has(rule.Resources, "users") ||
			has(rule.Resources, "groups") ||
			has(rule.Resources, "uids") ||
			has(rule.Resources, "userextras")) &&
			has(rule.Verbs, "impersonate:user-info") {
			dangerous = append(dangerous, "impersonate:user-info")
		}

		if has(rule.Resources, "serviceaccounts") &&
			has(rule.Verbs, "impersonate:serviceaccount") {
			dangerous = append(dangerous, "impersonate:serviceaccount")
		}

		if has(rule.Resources, "nodes") {
			if has(rule.Verbs, "impersonate:arbitrary-node") {
				dangerous = append(dangerous, "impersonate:arbitrary-node")
			}
			if has(rule.Verbs, "impersonate:associated-node") {
				dangerous = append(dangerous, "impersonate:associated-node")
			}
		}
	}

	return dangerous
}
