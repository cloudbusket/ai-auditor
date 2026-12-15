package checks

import (
	"fmt"
	"sort"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

type kubernetesServiceAccountAssessment struct {
	namespace  string
	name       string
	bindings   []map[string]any
	privileges []map[string]any
	workloads  []map[string]any
	reasons    map[string]bool
}

func checkKubernetesServiceAccountSecurity(report *Report, k8s *k8sinventory.Inventory) {
	if k8s == nil {
		return
	}

	resources := []string{
		"service_accounts", "pods", "roles", "cluster_roles",
		"role_bindings", "cluster_role_bindings",
	}

	unavailable := make([]string, 0)
	for _, resource := range resources {
		if !kubernetesResourceCollected(k8s, resource) {
			unavailable = append(unavailable, resource)
		}
	}

	accounts := make(map[string]k8sinventory.ServiceAccount, len(k8s.ServiceAccounts))
	for _, account := range k8s.ServiceAccounts {
		accounts[kubernetesServiceAccountKey(account.Namespace, account.Name)] = account
	}

	assessments := make(map[string]*kubernetesServiceAccountAssessment)
	unresolved := 0

	getAssessment := func(namespace, name string) *kubernetesServiceAccountAssessment {
		key := kubernetesServiceAccountKey(namespace, name)
		if assessments[key] == nil {
			assessments[key] = &kubernetesServiceAccountAssessment{
				namespace: namespace,
				name:      name,
				reasons:   make(map[string]bool),
			}
		}
		return assessments[key]
	}

	processBinding := func(kind, name, namespace string, roleRef k8sinventory.RBACRoleRef, subjects []k8sinventory.RBACSubject) {
		serviceAccounts := make([]k8sinventory.RBACSubject, 0)
		seenServiceAccounts := make(map[string]bool)
		appendServiceAccount := func(subject k8sinventory.RBACSubject) {
			if subject.Name == "" || subject.Namespace == "" {
				unresolved++
				return
			}
			key := kubernetesServiceAccountKey(subject.Namespace, subject.Name)
			if !seenServiceAccounts[key] {
				seenServiceAccounts[key] = true
				serviceAccounts = append(serviceAccounts, subject)
			}
		}

		for _, subject := range subjects {
			switch subject.Kind {
			case "ServiceAccount":
				if subject.Namespace == "" && kind == "RoleBinding" {
					subject.Namespace = namespace
				}
				appendServiceAccount(subject)
			case "Group":
				if !kubernetesServiceAccountGroup(subject.Name) {
					continue
				}
				if !kubernetesResourceCollected(k8s, "service_accounts") {
					unresolved++
					continue
				}
				for _, account := range k8s.ServiceAccounts {
					if kubernetesServiceAccountGroupMatches(subject.Name, account.Namespace) {
						appendServiceAccount(k8sinventory.RBACSubject{
							Kind: "ServiceAccount", Name: account.Name, Namespace: account.Namespace,
						})
					}
				}
			}
		}
		if len(serviceAccounts) == 0 {
			return
		}

		rules, resolved := resolveKubernetesRoleBindingRules(k8s, roleRef, namespace)
		clusterAdmin := roleRef.Kind == "ClusterRole" && roleRef.Name == "cluster-admin"
		if kind == "ClusterRoleBinding" && roleRef.Kind != "ClusterRole" {
			resolved = false
		}
		if !resolved && !clusterAdmin {
			unresolved++
			return
		}
		if !resolved {
			unresolved++
		}

		scope := "cluster"
		if namespace != "" {
			scope = "namespace"
		}

		for _, subject := range serviceAccounts {
			key := kubernetesServiceAccountKey(subject.Namespace, subject.Name)
			if kubernetesResourceCollected(k8s, "service_accounts") {
				if _, exists := accounts[key]; !exists {
					unresolved++
				}
			}

			assessment := getAssessment(subject.Namespace, subject.Name)
			assessment.bindings = append(assessment.bindings, map[string]any{
				"binding_kind": kind,
				"binding_name": name,
				"scope":        scope,
				"namespace":    namespace,
				"role_kind":    roleRef.Kind,
				"role_name":    roleRef.Name,
			})

			if clusterAdmin {
				assessment.reasons["cluster_admin"] = true
				assessment.privileges = append(assessment.privileges, map[string]any{
					"type":        "cluster_admin",
					"description": "Binding grants the built-in cluster-admin ClusterRole.",
				})
			}

			for index, rule := range rules {
				reasons := kubernetesServiceAccountPrivilegeReasons(rule)
				if len(reasons) == 0 {
					continue
				}
				for _, reason := range reasons {
					assessment.reasons[reason] = true
				}
				assessment.privileges = append(assessment.privileges, map[string]any{
					"type":           "rbac_rule",
					"rule_index":     index,
					"reasons":        reasons,
					"verbs":          rule.Verbs,
					"api_groups":     rule.APIGroups,
					"resources":      rule.Resources,
					"resource_names": rule.ResourceNames,
				})
			}
		}
	}

	if kubernetesResourceCollected(k8s, "role_bindings") {
		for _, binding := range k8s.RoleBindings {
			processBinding("RoleBinding", binding.Name, binding.Namespace, binding.RoleRef, binding.Subjects)
		}
	}
	if kubernetesResourceCollected(k8s, "cluster_role_bindings") {
		for _, binding := range k8s.ClusterRoleBindings {
			processBinding("ClusterRoleBinding", binding.Name, "", binding.RoleRef, binding.Subjects)
		}
	}

	if kubernetesResourceCollected(k8s, "pods") {
		for _, pod := range k8s.Pods {
			name := pod.ServiceAccountName
			if name == "" {
				name = "default"
			}
			assessment := assessments[kubernetesServiceAccountKey(pod.Namespace, name)]
			if assessment == nil {
				continue
			}

			automount, source := "unknown", "unknown"
			if pod.AutomountServiceAccountToken != nil {
				source = "pod"
				if *pod.AutomountServiceAccountToken {
					automount = "enabled"
				} else {
					automount = "disabled"
				}
			} else if account, exists := accounts[kubernetesServiceAccountKey(pod.Namespace, name)]; exists {
				source = "service_account"
				if account.AutomountServiceAccountToken == nil {
					automount = "default_permits_automount"
				} else if *account.AutomountServiceAccountToken {
					automount = "enabled"
				} else {
					automount = "disabled"
				}
			} else if kubernetesResourceCollected(k8s, "service_accounts") {
				source = "service_account_not_found"
			}

			assessment.workloads = append(assessment.workloads, map[string]any{
				"namespace":              pod.Namespace,
				"pod":                    pod.Name,
				"token_automount":        automount,
				"token_automount_source": source,
			})
		}
	}

	resourceCount := len(k8s.ServiceAccounts) + len(k8s.Pods) + len(k8s.Roles) +
		len(k8s.ClusterRoles) + len(k8s.RoleBindings) + len(k8s.ClusterRoleBindings)

	coverage := CoverageCompleted
	message := "ServiceAccount privileges and observed workload token-automount settings were assessed."
	if len(unavailable) > 0 || unresolved > 0 {
		coverage = CoveragePartial
		message = fmt.Sprintf(
			"ServiceAccount assessment is incomplete. Unavailable collections: %v. Unresolved ServiceAccount subjects or role references: %d. Findings cover only successfully resolved grants.",
			unavailable, unresolved,
		)
	}
	report.AddCoverage(Coverage{
		Provider:      "kubernetes",
		Category:      "service_account_security",
		Status:        coverage,
		ResourceCount: int64(resourceCount),
		Message:       message,
	})

	keys := make([]string, 0, len(assessments))
	for key := range assessments {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	findingCount := 0
	for _, key := range keys {
		assessment := assessments[key]
		if len(assessment.reasons) == 0 {
			continue
		}
		findingCount++

		status := StatusWarning
		severity := "high"
		if assessment.reasons["cluster_admin"] {
			status = StatusCritical
			severity = "critical"
		}

		workloadCount := len(assessment.workloads)
		tokenExposure := "no_observed_workloads"
		if workloadCount > 0 {
			anyExplicitEnabled, anyDefaultPermitted, allDisabled := false, false, true
			for _, workload := range assessment.workloads {
				switch workload["token_automount"] {
				case "enabled":
					anyExplicitEnabled = true
				case "default_permits_automount":
					anyDefaultPermitted = true
				case "disabled":
				default:
					allDisabled = false
				}
			}
			switch {
			case anyExplicitEnabled && anyDefaultPermitted:
				tokenExposure = "automount_permitted_on_observed_workloads"
			case anyExplicitEnabled:
				tokenExposure = "explicitly_enabled_on_observed_workload"
			case anyDefaultPermitted:
				tokenExposure = "default_permits_automount_on_observed_workload"
			case allDisabled:
				tokenExposure = "disabled_on_observed_workloads"
			default:
				tokenExposure = "unknown"
			}
		}

		report.Add(Finding{
			ID:       "K8S019",
			Category: "kubernetes",
			Asset:    key,
			Status:   status,
			Severity: severity,
			Message: fmt.Sprintf(
				"ServiceAccount %q in namespace %q has elevated effective Kubernetes privileges.",
				assessment.name, assessment.namespace,
			),
			Description:    "The ServiceAccount receives sensitive or broad permissions through effective RoleBinding or ClusterRoleBinding grants. Workload token-automount settings are exposure context; disabling automount does not remove RBAC permissions.",
			Recommendation: "Apply least-privilege RBAC. Remove unnecessary cluster-admin, wildcard, secret-reading, workload-creation, and dangerous role-management permissions. Disable token automount for workloads that do not need Kubernetes API access.",
			Evidence: map[string]any{
				"service_account": map[string]any{
					"namespace": assessment.namespace,
					"name":      assessment.name,
				},
				"privilege_reasons": assessment.reasons,
				"bindings":          assessment.bindings,
				"privileges":        assessment.privileges,
				"workload_count":    workloadCount,
				"workloads":         assessment.workloads,
				"token_exposure":    tokenExposure,
			},
		})
	}

	if findingCount == 0 && coverage == CoverageCompleted {
		report.Add(Finding{
			ID:          "K8S019",
			Category:    "kubernetes",
			Asset:       "cluster ServiceAccounts",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "No elevated ServiceAccount privileges were identified in the collected RBAC grants.",
			Description: "Effective ServiceAccount permissions were assessed through RoleBindings and ClusterRoleBindings and correlated with observed Pods.",
			Evidence: map[string]any{
				"service_accounts_checked":      len(k8s.ServiceAccounts),
				"role_bindings_checked":         len(k8s.RoleBindings),
				"cluster_role_bindings_checked": len(k8s.ClusterRoleBindings),
			},
		})
	}
}

func kubernetesServiceAccountGroup(group string) bool {
	return group == "system:serviceaccounts" ||
		group == "system:authenticated" ||
		(len(group) > len("system:serviceaccounts:") &&
			group[:len("system:serviceaccounts:")] == "system:serviceaccounts:")
}

func kubernetesServiceAccountGroupMatches(group, namespace string) bool {
	switch group {
	case "system:serviceaccounts", "system:authenticated":
		return true
	default:
		prefix := "system:serviceaccounts:"
		return len(group) > len(prefix) &&
			group[:len(prefix)] == prefix &&
			group[len(prefix):] == namespace
	}
}

func kubernetesServiceAccountKey(namespace, name string) string {
	return namespace + "/" + name
}

func kubernetesServiceAccountPrivilegeReasons(rule k8sinventory.RBACPolicyRule) []string {
	contains := func(values []string, target string) bool {
		for _, value := range values {
			if value == target || value == "*" {
				return true
			}
		}
		return false
	}
	verb := func(target string) bool { return contains(rule.Verbs, target) }
	group := func(target string) bool { return contains(rule.APIGroups, target) }
	resource := func(target string) bool { return contains(rule.Resources, target) }

	reasons := make([]string, 0, 5)
	if len(kubernetesRBACWildcardDimensions(rule)) > 0 {
		reasons = append(reasons, "wildcard_permissions")
	}
	if len(kubernetesRBACDangerousVerbsForRule(rule)) > 0 {
		reasons = append(reasons, "dangerous_rbac_verbs")
	}
	if group("") && resource("secrets") &&
		(verb("get") || verb("list") || verb("watch")) {
		reasons = append(reasons, "read_secrets")
	}
	createsWorkloads :=
		(group("") && resource("pods")) ||
			(group("apps") && (resource("deployments") || resource("replicasets") ||
				resource("statefulsets") || resource("daemonsets"))) ||
			(group("batch") && (resource("jobs") || resource("cronjobs")))
	if verb("create") && createsWorkloads {
		reasons = append(reasons, "create_workloads")
	}
	if group("") && (verb("create") || verb("get")) &&
		(resource("pods/exec") || resource("pods/attach")) {
		reasons = append(reasons, "interactive_pod_access")
	}
	return reasons
}
