package checks

import (
	"fmt"
	"sort"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

type kubernetesAnonymousGrant struct {
	bindingKind string
	bindingName string
	namespace   string
	roleRef     k8sinventory.RBACRoleRef
	subjects    []map[string]string
	rules       []k8sinventory.RBACPolicyRule
	resolved    bool
}

func checkKubernetesAnonymousAccessSecurity(
	report *Report,
	k8s *k8sinventory.Inventory,
) {
	if k8s == nil {
		return
	}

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

	grants := make([]kubernetesAnonymousGrant, 0)
	unresolved := 0

	processBinding := func(
		kind, name, namespace string,
		roleRef k8sinventory.RBACRoleRef,
		subjects []k8sinventory.RBACSubject,
	) {
		matched := make([]map[string]string, 0, len(subjects))
		seenSubjects := make(map[string]struct{}, len(subjects))

		for _, subject := range subjects {
			anonymous := (subject.Kind == "User" && subject.Name == "system:anonymous") ||
				(subject.Kind == "Group" && subject.Name == "system:unauthenticated")
			if !anonymous {
				continue
			}

			key := subject.Kind + "\x00" + subject.Name + "\x00" + subject.APIGroup
			if _, exists := seenSubjects[key]; exists {
				continue
			}
			seenSubjects[key] = struct{}{}

			matched = append(matched, map[string]string{
				"kind":      subject.Kind,
				"name":      subject.Name,
				"api_group": subject.APIGroup,
			})
		}

		if len(matched) == 0 {
			return
		}

		sort.Slice(matched, func(i, j int) bool {
			if matched[i]["kind"] != matched[j]["kind"] {
				return matched[i]["kind"] < matched[j]["kind"]
			}
			return matched[i]["name"] < matched[j]["name"]
		})

		grant := kubernetesAnonymousGrant{
			bindingKind: kind,
			bindingName: name,
			namespace:   namespace,
			roleRef:     roleRef,
			subjects:    matched,
		}

		if kind == "ClusterRoleBinding" && roleRef.Kind != "ClusterRole" {
			unresolved++
		} else {
			grant.rules, grant.resolved = resolveKubernetesRoleBindingRules(
				k8s, roleRef, namespace,
			)
			if !grant.resolved {
				unresolved++
			}
		}

		grants = append(grants, grant)
	}

	if kubernetesResourceCollected(k8s, "role_bindings") {
		for _, binding := range k8s.RoleBindings {
			processBinding(
				"RoleBinding",
				binding.Name,
				binding.Namespace,
				binding.RoleRef,
				binding.Subjects,
			)
		}
	}

	if kubernetesResourceCollected(k8s, "cluster_role_bindings") {
		for _, binding := range k8s.ClusterRoleBindings {
			processBinding(
				"ClusterRoleBinding",
				binding.Name,
				"",
				binding.RoleRef,
				binding.Subjects,
			)
		}
	}

	resourceCount := len(k8s.Roles) + len(k8s.ClusterRoles) +
		len(k8s.RoleBindings) + len(k8s.ClusterRoleBindings)

	coverage := CoverageCompleted
	message := "RoleBindings and ClusterRoleBindings were assessed for grants to anonymous Kubernetes identities."
	if len(unavailable) > 0 || unresolved > 0 {
		coverage = CoveragePartial
		message = fmt.Sprintf(
			"Anonymous-access assessment is incomplete. Unavailable collections: %v. Unresolved anonymous role references: %d. Findings include grants identified from available binding data.",
			unavailable,
			unresolved,
		)
	}

	report.AddCoverage(Coverage{
		Provider:      "kubernetes",
		Category:      "rbac_anonymous_access",
		Status:        coverage,
		ResourceCount: int64(resourceCount),
		Message:       message,
	})

	for _, grant := range grants {
		scope := "cluster"
		asset := grant.bindingKind + "/" + grant.bindingName
		if grant.namespace != "" {
			scope = "namespace"
			asset = grant.namespace + "/" + asset
		}

		privilegeReasons := make(map[string]bool)
		matchingRules := make([]map[string]any, 0)

		for index, rule := range grant.rules {
			wildcards := kubernetesRBACWildcardDimensions(rule)
			dangerous := kubernetesRBACDangerousVerbsForRule(rule)

			if len(wildcards) > 0 {
				privilegeReasons["wildcard_permissions"] = true
			}
			if len(dangerous) > 0 {
				privilegeReasons["dangerous_rbac_verbs"] = true
			}

			has := func(values []string, target string) bool {
				for _, value := range values {
					if value == target || value == "*" {
						return true
					}
				}
				return false
			}

			coreAPI := has(rule.APIGroups, "")
			if coreAPI && has(rule.Resources, "secrets") &&
				(has(rule.Verbs, "get") || has(rule.Verbs, "list") || has(rule.Verbs, "watch")) {
				privilegeReasons["read_secrets"] = true
			}

			createsWorkloads :=
				(coreAPI && has(rule.Resources, "pods")) ||
					(has(rule.APIGroups, "apps") &&
						(has(rule.Resources, "deployments") ||
							has(rule.Resources, "replicasets") ||
							has(rule.Resources, "statefulsets") ||
							has(rule.Resources, "daemonsets"))) ||
					(has(rule.APIGroups, "batch") &&
						(has(rule.Resources, "jobs") || has(rule.Resources, "cronjobs")))

			if has(rule.Verbs, "create") && createsWorkloads {
				privilegeReasons["create_workloads"] = true
			}

			if coreAPI &&
				(has(rule.Resources, "pods/exec") || has(rule.Resources, "pods/attach")) &&
				(has(rule.Verbs, "create") || has(rule.Verbs, "get")) {
				privilegeReasons["interactive_pod_access"] = true
			}

			matchingRules = append(matchingRules, map[string]any{
				"rule_index":        index,
				"verbs":             rule.Verbs,
				"api_groups":        rule.APIGroups,
				"resources":         rule.Resources,
				"resource_names":    rule.ResourceNames,
				"non_resource_urls": rule.NonResourceURLs,
				"wildcards":         wildcards,
				"dangerous_verbs":   dangerous,
			})
		}

		status := StatusWarning
		severity := "medium"

		clusterAdmin := grant.resolved &&
			grant.roleRef.Kind == "ClusterRole" &&
			grant.roleRef.Name == "cluster-admin"

		if clusterAdmin {
			status = StatusCritical
			severity = "critical"
		} else if !grant.resolved {
			severity = "unknown"
		} else if len(privilegeReasons) > 0 {
			severity = "high"
		}

		report.Add(Finding{
			ID:       "K8S020",
			Category: "kubernetes",
			Asset:    asset,
			Status:   status,
			Severity: severity,
			Message: fmt.Sprintf(
				"%s %q grants permissions to an anonymous Kubernetes identity.",
				grant.bindingKind,
				grant.bindingName,
			),
			Description:    "The binding includes system:anonymous or system:unauthenticated. These grants are exploitable only when the API server permits anonymous authentication; that server configuration is not established by RBAC inventory.",
			Recommendation: "Remove unnecessary anonymous User and Group subjects and restrict their role permissions. Independently review API-server anonymous-authentication settings against the cluster's intended unauthenticated access policy.",
			Evidence: map[string]any{
				"binding_kind":             grant.bindingKind,
				"binding_name":             grant.bindingName,
				"binding_scope":            scope,
				"namespace":                grant.namespace,
				"role_api_group":           grant.roleRef.APIGroup,
				"role_kind":                grant.roleRef.Kind,
				"role_name":                grant.roleRef.Name,
				"anonymous_subjects":       grant.subjects,
				"role_resolved":            grant.resolved,
				"effective_rules":          matchingRules,
				"privilege_reasons":        privilegeReasons,
				"anonymous_authentication": "not_assessed",
				"exploitability_note":      "Grant exploitability depends on API-server anonymous authentication being enabled.",
			},
		})
	}

	if len(grants) == 0 && coverage == CoverageCompleted {
		report.Add(Finding{
			ID:          "K8S020",
			Category:    "kubernetes",
			Asset:       "cluster RBAC",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "No RBAC grants to system:anonymous or system:unauthenticated were identified.",
			Description: "Collected RoleBindings and ClusterRoleBindings were assessed for anonymous user and unauthenticated group subjects.",
			Evidence: map[string]any{
				"role_bindings_checked":         len(k8s.RoleBindings),
				"cluster_role_bindings_checked": len(k8s.ClusterRoleBindings),
			},
		})
	}
}
