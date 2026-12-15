package checks

import (
	"fmt"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func checkKubernetes(report *Report, inv *inventory.Inventory) {
	if inv == nil || inv.Kubernetes == nil {
		report.Add(Finding{
			ID:          "K8S001",
			Category:    "kubernetes",
			Asset:       "cluster",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "Kubernetes inventory is unavailable; Kubernetes checks were skipped.",
			Description: "No Kubernetes inventory was provided to the checks engine.",
		})
		return
	}

	k8s := inv.Kubernetes

	if !k8s.Configured {
		report.Add(Finding{
			ID:          "K8S001",
			Category:    "kubernetes",
			Asset:       "cluster",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "Kubernetes is not configured; Kubernetes checks were skipped.",
			Description: "No kubeconfig or in-cluster configuration was detected. This is informational because Kubernetes is optional.",
			Evidence: map[string]any{
				"configured": false,
				"connected":  false,
			},
		})
		return
	}

	if !k8s.Connected {
		report.Add(Finding{
			ID:             "K8S001",
			Category:       "kubernetes",
			Asset:          "cluster",
			Status:         StatusWarning,
			Severity:       "medium",
			Message:        "Kubernetes configuration was found, but the API server is unreachable.",
			Description:    "Kubernetes security checks could not run because the auditor could not connect to the configured cluster.",
			Recommendation: "Verify the kubeconfig context, network connectivity, API server availability, and auditor permissions.",
			Evidence: map[string]any{
				"configured": true,
				"connected":  false,
				"context":    k8s.Context,
				"error":      k8s.Error,
			},
		})
		return
	}

	report.Add(Finding{
		ID:          "K8S001",
		Category:    "kubernetes",
		Asset:       "cluster",
		Status:      StatusPass,
		Severity:    "info",
		Message:     "Kubernetes cluster connection is available.",
		Description: "The auditor connected to the configured Kubernetes API server.",
		Evidence: map[string]any{
			"configured":       true,
			"connected":        true,
			"context":          k8s.Context,
			"server_version":   k8s.ServerVersion,
			"platform_version": k8s.PlatformVersion,
		},
	})

	checkKubernetesCollection(report, k8s)
	checkKubernetesPods(report, k8s)
	checkKubernetesDeployments(report, k8s)
	checkKubernetesServices(report, k8s)
	checkKubernetesWorkloadSecurity(report, k8s)
	checkKubernetesRBACSecurity(report, k8s)
	checkKubernetesAnonymousAccessSecurity(report, k8s)
	checkKubernetesServiceAccountSecurity(report, k8s)
}

// kubernetesResourceCollected determines whether a specific resource was
// successfully collected. Inventories created before per-resource status
// tracking retain the legacy CollectionErrors behaviour.
func kubernetesResourceCollected(k8s *k8sinventory.Inventory, resource string) bool {
	if k8s == nil {
		return false
	}

	if k8s.CollectionStatus == nil {
		return len(k8s.CollectionErrors) == 0
	}

	result, ok := k8s.CollectionStatus[resource]
	return ok && result.Status == k8sinventory.CollectionSuccess
}

func checkKubernetesCollection(report *Report, k8s *k8sinventory.Inventory) {
	if k8s.CollectionStatus == nil {
		if len(k8s.CollectionErrors) == 0 {
			report.Add(Finding{
				ID:          "K8S002",
				Category:    "kubernetes",
				Asset:       "cluster inventory",
				Status:      StatusPass,
				Severity:    "info",
				Message:     "Kubernetes inventory collection completed without reported errors.",
				Description: "The configured Kubernetes collectors did not report collection errors.",
			})
			return
		}

		report.Add(Finding{
			ID:             "K8S002",
			Category:       "kubernetes",
			Asset:          "cluster inventory",
			Status:         StatusWarning,
			Severity:       "medium",
			Message:        fmt.Sprintf("Kubernetes inventory collection reported %d error(s).", len(k8s.CollectionErrors)),
			Description:    "Some Kubernetes resources may be missing from this assessment. Missing resources must not be interpreted as proof that no security issues exist.",
			Recommendation: "Review the collection errors and verify that the auditor's Kubernetes identity has the required read-only permissions.",
			Evidence: map[string]any{
				"collection_errors": k8s.CollectionErrors,
			},
		})
		return
	}

	expectedResources := []string{
		"nodes",
		"namespaces",
		"service_accounts",
		"pods",
		"deployments",
		"services",
		"persistent_volumes",
		"storage_classes",
		"roles",
		"cluster_roles",
		"role_bindings",
		"cluster_role_bindings",
	}

	failed := make(map[string]string)
	notAttempted := make([]string, 0)
	unknown := make(map[string]string)

	for _, resource := range expectedResources {
		result, ok := k8s.CollectionStatus[resource]
		if !ok {
			unknown[resource] = "missing status entry"
			continue
		}

		switch result.Status {
		case k8sinventory.CollectionSuccess:
			// Successfully collected.
		case k8sinventory.CollectionFailed:
			failed[resource] = result.Error
		case k8sinventory.CollectionNotAttempted:
			notAttempted = append(notAttempted, resource)
		default:
			unknown[resource] = fmt.Sprintf("unrecognized status: %q", result.Status)
		}
	}

	if len(failed) == 0 && len(notAttempted) == 0 && len(unknown) == 0 {
		report.Add(Finding{
			ID:          "K8S002",
			Category:    "kubernetes",
			Asset:       "cluster inventory",
			Status:      StatusPass,
			Severity:    "info",
			Message:     "Kubernetes inventory collection completed successfully for all tracked resources.",
			Description: "All expected Kubernetes resource collectors completed without errors.",
			Evidence: map[string]any{
				"collection_status": k8s.CollectionStatus,
			},
		})
		return
	}

	report.Add(Finding{
		ID:             "K8S002",
		Category:       "kubernetes",
		Asset:          "cluster inventory",
		Status:         StatusWarning,
		Severity:       "medium",
		Message:        fmt.Sprintf("Kubernetes inventory collection is incomplete: %d failed resource(s), %d not attempted, %d unknown.", len(failed), len(notAttempted), len(unknown)),
		Description:    "Some Kubernetes resources may be missing from this assessment. Missing or unrecognized collection statuses must not be interpreted as proof that no security issues exist.",
		Recommendation: "Review the resource collection errors and verify that the auditor's Kubernetes identity has the required read-only permissions.",
		Evidence: map[string]any{
			"failed_resources":  failed,
			"not_attempted":     notAttempted,
			"unknown_resources": unknown,
			"collection_status": k8s.CollectionStatus,
			"collection_errors": k8s.CollectionErrors,
		},
	})
}

func checkKubernetesPods(report *Report, k8s *k8sinventory.Inventory) {
	failed := 0
	pending := 0
	highRestarts := 0

	for _, pod := range k8s.Pods {
		asset := pod.Namespace + "/" + pod.Name

		switch strings.ToLower(pod.Phase) {
		case "failed":
			failed++
			report.Add(Finding{
				ID:             "K8S003",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         StatusCritical,
				Severity:       "high",
				Message:        fmt.Sprintf("Pod %s is in Failed phase.", asset),
				Description:    "The Kubernetes API reports this pod as failed.",
				Recommendation: "Inspect the pod with kubectl describe pod and review its events and container logs.",
				Evidence: map[string]any{
					"namespace":        pod.Namespace,
					"name":             pod.Name,
					"phase":            pod.Phase,
					"node":             pod.NodeName,
					"restart_count":    pod.RestartCount,
					"ready_containers": pod.ReadyContainers,
					"total_containers": pod.TotalContainers,
				},
			})

		case "pending":
			pending++
			report.Add(Finding{
				ID:             "K8S004",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         StatusWarning,
				Severity:       "medium",
				Message:        fmt.Sprintf("Pod %s is still Pending.", asset),
				Description:    "The pod has not reached the Running or Succeeded phase.",
				Recommendation: "Inspect scheduling events, resource requests, node capacity, and volume attachment status.",
				Evidence: map[string]any{
					"namespace": pod.Namespace,
					"name":      pod.Name,
					"phase":     pod.Phase,
					"node":      pod.NodeName,
				},
			})
		}

		if pod.RestartCount >= 5 {
			highRestarts++
			report.Add(Finding{
				ID:             "K8S005",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         StatusWarning,
				Severity:       "medium",
				Message:        fmt.Sprintf("Pod %s has restarted %d times.", asset, pod.RestartCount),
				Description:    "A high container restart count may indicate crashes, resource pressure, or application instability.",
				Recommendation: "Inspect container logs, previous container logs, pod events, and resource limits.",
				Evidence: map[string]any{
					"namespace":     pod.Namespace,
					"name":          pod.Name,
					"restart_count": pod.RestartCount,
				},
			})
		}
	}

	if !kubernetesResourceCollected(k8s, "pods") {
		return
	}

	if failed == 0 {
		report.Add(Finding{
			ID:       "K8S003",
			Category: "kubernetes",
			Asset:    "cluster pods",
			Status:   StatusPass,
			Severity: "info",
			Message:  "No failed pods were found in the collected inventory.",
			Evidence: map[string]any{
				"checked_pods": len(k8s.Pods),
				"failed_pods":  0,
			},
		})
	}

	if pending == 0 {
		report.Add(Finding{
			ID:       "K8S004",
			Category: "kubernetes",
			Asset:    "cluster pods",
			Status:   StatusPass,
			Severity: "info",
			Message:  "No Pending pods were found in the collected inventory.",
			Evidence: map[string]any{
				"checked_pods": len(k8s.Pods),
				"pending_pods": 0,
			},
		})
	}

	if highRestarts == 0 {
		report.Add(Finding{
			ID:       "K8S005",
			Category: "kubernetes",
			Asset:    "cluster pods",
			Status:   StatusPass,
			Severity: "info",
			Message:  "No pods with five or more restarts were found.",
			Evidence: map[string]any{
				"checked_pods":      len(k8s.Pods),
				"high_restart_pods": 0,
				"restart_threshold": 5,
			},
		})
	}
}

func checkKubernetesDeployments(report *Report, k8s *k8sinventory.Inventory) {
	underReplicated := 0

	for _, deployment := range k8s.Deployments {
		if deployment.ReadyReplicas >= deployment.Replicas {
			continue
		}

		underReplicated++
		asset := deployment.Namespace + "/" + deployment.Name

		report.Add(Finding{
			ID:       "K8S006",
			Category: "kubernetes",
			Asset:    asset,
			Status:   StatusWarning,
			Severity: "medium",
			Message: fmt.Sprintf(
				"Deployment %s has %d ready replicas out of %d desired replicas.",
				asset, deployment.ReadyReplicas, deployment.Replicas,
			),
			Description:    "The deployment currently has fewer ready replicas than its desired replica count.",
			Recommendation: "Inspect deployment events, pod readiness probes, scheduling constraints, and resource availability.",
			Evidence: map[string]any{
				"namespace":          deployment.Namespace,
				"name":               deployment.Name,
				"desired_replicas":   deployment.Replicas,
				"ready_replicas":     deployment.ReadyReplicas,
				"available_replicas": deployment.AvailableReplicas,
			},
		})
	}

	if underReplicated == 0 && kubernetesResourceCollected(k8s, "deployments") {
		report.Add(Finding{
			ID:       "K8S006",
			Category: "kubernetes",
			Asset:    "cluster deployments",
			Status:   StatusPass,
			Severity: "info",
			Message:  "No under-replicated deployments were found in the collected inventory.",
			Evidence: map[string]any{
				"checked_deployments": len(k8s.Deployments),
				"under_replicated":    0,
			},
		})
	}
}

// checkKubernetesWorkloadSecurity owns the single coverage record for
// all Kubernetes workload-security checks.
func checkKubernetesWorkloadSecurity(report *Report, k8s *k8sinventory.Inventory) {
	coverage := CoveragePartial
	message := "Pod collection was incomplete; findings cover only the pods that were successfully observed."
	if kubernetesResourceCollected(k8s, "pods") {
		coverage = CoverageCompleted
		message = "Workload security configuration was assessed for all collected pods."
	}

	report.AddCoverage(Coverage{
		Provider:      "kubernetes",
		Category:      "workload_security",
		Status:        coverage,
		ResourceCount: int64(len(k8s.Pods)),
		Message:       message,
	})

	checkKubernetesPrivilegedContainers(report, k8s)
	checkKubernetesHostPathVolumes(report, k8s)
	checkKubernetesHostNamespaceSharing(report, k8s)
	checkKubernetesRootExecution(report, k8s)
	checkKubernetesDangerousCapabilities(report, k8s)
	checkKubernetesPrivilegeEscalation(report, k8s)
}

// checkKubernetesRootExecution evaluates effective container identity settings.
func checkKubernetesRootExecution(report *Report, k8s *k8sinventory.Inventory) {
	for _, pod := range k8s.Pods {
		for _, container := range pod.Containers {
			var configuredUID *int64
			var runAsNonRoot *bool

			if pod.SecurityContext != nil {
				configuredUID = pod.SecurityContext.RunAsUser
				runAsNonRoot = pod.SecurityContext.RunAsNonRoot
			}
			if container.SecurityContext != nil {
				if container.SecurityContext.RunAsUser != nil {
					configuredUID = container.SecurityContext.RunAsUser
				}
				if container.SecurityContext.RunAsNonRoot != nil {
					runAsNonRoot = container.SecurityContext.RunAsNonRoot
				}
			}

			reason := ""
			status := StatusWarning
			severity := "low"
			message := ""

			switch {
			case container.RuntimeUser != nil && container.RuntimeUser.UID == 0:
				reason = "runtime_uid_zero"
				status = StatusCritical
				severity = "high"
				message = "is observed running with UID 0."
			case configuredUID != nil && *configuredUID == 0:
				reason = "configured_uid_zero"
				status = StatusCritical
				severity = "high"
				message = "is configured to run with UID 0."
			case configuredUID != nil && *configuredUID != 0:
				continue
			case runAsNonRoot != nil && *runAsNonRoot:
				continue
			case runAsNonRoot != nil && !*runAsNonRoot:
				reason = "run_as_non_root_disabled"
				severity = "medium"
				message = "explicitly disables the runAsNonRoot requirement."
			default:
				reason = "non_root_not_enforced"
				message = "does not explicitly enforce non-root execution."
			}

			asset := pod.Namespace + "/" + pod.Name + "/" + container.Name
			containerType := "container"
			if container.Init {
				containerType = "init container"
			}

			evidence := map[string]any{
				"namespace": pod.Namespace,
				"pod":       pod.Name,
				"container": container.Name,
				"init":      container.Init,
				"reason":    reason,
			}
			if configuredUID != nil {
				evidence["configured_run_as_user"] = *configuredUID
			}
			if runAsNonRoot != nil {
				evidence["configured_run_as_non_root"] = *runAsNonRoot
			}
			if container.RuntimeUser != nil {
				evidence["runtime_uid"] = container.RuntimeUser.UID
				evidence["runtime_gid"] = container.RuntimeUser.GID
			}

			report.Add(Finding{
				ID:             "K8S013",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         status,
				Severity:       severity,
				Message:        fmt.Sprintf("%s %s %s", containerType, asset, message),
				Description:    "Running workloads as root or failing to enforce non-root execution increases the impact of container compromise and weakens workload isolation.",
				Recommendation: "Configure runAsNonRoot: true and use a nonzero runAsUser at pod or container level. Verify the effective runtime identity and avoid root execution unless strictly required.",
				Evidence:       evidence,
			})
		}
	}
}

// checkKubernetesDangerousCapabilities reports containers that add Linux capabilities.
func checkKubernetesDangerousCapabilities(report *Report, k8s *k8sinventory.Inventory) {
	criticalCapabilities := map[string]bool{
		"SYS_ADMIN":  true,
		"SYS_MODULE": true,
		"SYS_RAWIO":  true,
		"SYS_PTRACE": true,
	}
	highRiskCapabilities := map[string]bool{
		"DAC_OVERRIDE":    true,
		"DAC_READ_SEARCH": true,
		"NET_ADMIN":       true,
		"NET_RAW":         true,
	}

	for _, pod := range k8s.Pods {
		for _, container := range pod.Containers {
			if container.SecurityContext == nil ||
				len(container.SecurityContext.CapabilitiesAdd) == 0 {
				continue
			}

			added := make([]string, 0, len(container.SecurityContext.CapabilitiesAdd))
			dropped := make([]string, 0, len(container.SecurityContext.CapabilitiesDrop))
			riskDetails := make(map[string]string)
			status := StatusWarning
			severity := "medium"

			for _, raw := range container.SecurityContext.CapabilitiesAdd {
				capability := strings.ToUpper(strings.TrimSpace(raw))
				capability = strings.TrimPrefix(capability, "CAP_")
				if capability == "" {
					continue
				}
				added = append(added, capability)

				switch {
				case criticalCapabilities[capability]:
					riskDetails[capability] = "critical"
					status = StatusCritical
					severity = "high"
				case highRiskCapabilities[capability]:
					riskDetails[capability] = "high"
					if status != StatusCritical {
						status = StatusWarning
						severity = "high"
					}
				default:
					riskDetails[capability] = "medium"
				}
			}

			if len(added) == 0 {
				continue
			}

			for _, raw := range container.SecurityContext.CapabilitiesDrop {
				capability := strings.ToUpper(strings.TrimSpace(raw))
				capability = strings.TrimPrefix(capability, "CAP_")
				if capability != "" {
					dropped = append(dropped, capability)
				}
			}

			asset := pod.Namespace + "/" + pod.Name + "/" + container.Name
			containerType := "container"
			if container.Init {
				containerType = "init container"
			}

			report.Add(Finding{
				ID:       "K8S014",
				Category: "kubernetes",
				Asset:    asset,
				Status:   status,
				Severity: severity,
				Message: fmt.Sprintf(
					"%s %s adds Linux capabilities that increase its privileges (%s).",
					containerType, asset, strings.Join(added, ", "),
				),
				Description:    "Additional Linux capabilities grant processes privileges beyond the default capability set and can weaken container isolation. The risk depends on which capabilities are added.",
				Recommendation: "Remove unnecessary added capabilities. Prefer dropping all capabilities and adding back only the minimum required capabilities. Review high-risk capabilities such as SYS_ADMIN, SYS_MODULE, NET_ADMIN, and SYS_PTRACE.",
				Evidence: map[string]any{
					"namespace":            pod.Namespace,
					"pod":                  pod.Name,
					"container":            container.Name,
					"init":                 container.Init,
					"added_capabilities":   added,
					"dropped_capabilities": dropped,
					"capability_risks":     riskDetails,
				},
			})
		}
	}
}

// checkKubernetesPrivilegeEscalation reports containers that allow privilege escalation.
// An unset allowPrivilegeEscalation defaults to true. Privileged containers and
// containers adding SYS_ADMIN are covered by their dedicated workload findings.
func checkKubernetesPrivilegeEscalation(report *Report, k8s *k8sinventory.Inventory) {
	for _, pod := range k8s.Pods {
		for _, container := range pod.Containers {
			var allowEscalation *bool
			privileged := false
			hasSysAdmin := false

			if container.SecurityContext != nil {
				allowEscalation = container.SecurityContext.AllowPrivilegeEscalation
				privileged = container.SecurityContext.Privileged != nil &&
					*container.SecurityContext.Privileged

				for _, raw := range container.SecurityContext.CapabilitiesAdd {
					capability := strings.ToUpper(strings.TrimSpace(raw))
					capability = strings.TrimPrefix(capability, "CAP_")
					if capability == "SYS_ADMIN" {
						hasSysAdmin = true
						break
					}
				}
			}

			// These conditions already have dedicated K8S010/K8S014 findings.
			if privileged || hasSysAdmin {
				continue
			}

			status := StatusWarning
			severity := "medium"
			reason := "default_enabled"
			message := "does not explicitly disable privilege escalation; the default permits it."

			if allowEscalation != nil {
				if !*allowEscalation {
					continue
				}
				severity = "high"
				reason = "explicitly_enabled"
				message = "is explicitly configured to allow privilege escalation."
			}

			asset := pod.Namespace + "/" + pod.Name + "/" + container.Name
			containerType := "container"
			if container.Init {
				containerType = "init container"
			}

			evidence := map[string]any{
				"namespace": pod.Namespace,
				"pod":       pod.Name,
				"container": container.Name,
				"init":      container.Init,
				"reason":    reason,
			}
			if allowEscalation != nil {
				evidence["allow_privilege_escalation"] = *allowEscalation
			} else {
				evidence["allow_privilege_escalation"] = "unset"
			}

			report.Add(Finding{
				ID:             "K8S015",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         status,
				Severity:       severity,
				Message:        fmt.Sprintf("%s %s %s", containerType, asset, message),
				Description:    "AllowPrivilegeEscalation controls whether a process can gain more privileges than its parent. When unset, Kubernetes defaults to allowing privilege escalation.",
				Recommendation: "Set allowPrivilegeEscalation: false for containers that do not require privilege escalation. Review privileged mode and added Linux capabilities separately.",
				Evidence:       evidence,
			})
		}
	}
}

// checkKubernetesHostNamespaceSharing reports pods that share host namespaces.
func checkKubernetesHostNamespaceSharing(report *Report, k8s *k8sinventory.Inventory) {
	for _, pod := range k8s.Pods {
		enabledModes := make([]string, 0, 3)
		if pod.HostNetwork {
			enabledModes = append(enabledModes, "hostNetwork")
		}
		if pod.HostPID {
			enabledModes = append(enabledModes, "hostPID")
		}
		if pod.HostIPC {
			enabledModes = append(enabledModes, "hostIPC")
		}
		if len(enabledModes) == 0 {
			continue
		}

		status := StatusWarning
		severity := "medium"
		if pod.HostPID || pod.HostIPC {
			status = StatusCritical
			severity = "high"
		}

		asset := pod.Namespace + "/" + pod.Name
		report.Add(Finding{
			ID:             "K8S012",
			Category:       "kubernetes",
			Asset:          asset,
			Status:         status,
			Severity:       severity,
			Message:        fmt.Sprintf("Pod %s shares host namespaces (%s).", asset, strings.Join(enabledModes, ", ")),
			Description:    "Host namespace sharing weakens pod isolation. Host networking exposes the node network namespace, while host PID or IPC sharing can expose host processes or inter-process communication resources.",
			Recommendation: "Disable hostNetwork, hostPID, and hostIPC unless explicitly required. Where required, restrict the workload to trusted namespaces and apply strong admission and node isolation controls.",
			Evidence: map[string]any{
				"namespace":     pod.Namespace,
				"pod":           pod.Name,
				"host_network":  pod.HostNetwork,
				"host_pid":      pod.HostPID,
				"host_ipc":      pod.HostIPC,
				"enabled_modes": enabledModes,
			},
		})
	}
}

// checkKubernetesPrivilegedContainers reports containers explicitly configured
// to run in privileged mode. Unset security settings are not treated as true.
func checkKubernetesPrivilegedContainers(report *Report, k8s *k8sinventory.Inventory) {
	for _, pod := range k8s.Pods {
		for _, container := range pod.Containers {
			if container.SecurityContext == nil ||
				container.SecurityContext.Privileged == nil ||
				!*container.SecurityContext.Privileged {
				continue
			}

			asset := pod.Namespace + "/" + pod.Name + "/" + container.Name
			containerType := "container"
			if container.Init {
				containerType = "init container"
			}

			report.Add(Finding{
				ID:             "K8S010",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         StatusCritical,
				Severity:       "high",
				Message:        fmt.Sprintf("%s %s is explicitly configured to run in privileged mode.", containerType, asset),
				Description:    "Privileged containers receive elevated access to the host and can weaken the isolation provided by the container runtime.",
				Recommendation: "Remove privileged mode unless it is strictly required. Where elevated access is necessary, isolate the workload and apply the minimum required Linux capabilities and host permissions.",
				Evidence: map[string]any{
					"namespace":  pod.Namespace,
					"pod":        pod.Name,
					"container":  container.Name,
					"init":       container.Init,
					"privileged": true,
				},
			})
		}
	}
}

// checkKubernetesHostPathVolumes reports pod volumes that expose paths on
// the Kubernetes node to workloads. Findings are aggregated per pod/volume.
func checkKubernetesHostPathVolumes(report *Report, k8s *k8sinventory.Inventory) {
	for _, pod := range k8s.Pods {
		for _, volume := range pod.HostPathVolumes {
			mounts := make([]map[string]any, 0)
			hasWritableMount := false

			for _, container := range pod.Containers {
				for _, mount := range container.Mounts {
					if mount.VolumeName != volume.Name {
						continue
					}

					mounts = append(mounts, map[string]any{
						"container":  container.Name,
						"init":       container.Init,
						"mount_path": mount.MountPath,
						"read_only":  mount.ReadOnly,
					})

					if !mount.ReadOnly {
						hasWritableMount = true
					}
				}
			}

			status := StatusWarning
			severity := "low"
			access := "declared but not mounted by an observed container"

			if hasWritableMount {
				status = StatusCritical
				severity = "high"
				access = "mounted with write access"
			} else if len(mounts) > 0 {
				severity = "medium"
				access = "mounted read-only"
			}

			asset := pod.Namespace + "/" + pod.Name + "/" + volume.Name

			report.Add(Finding{
				ID:             "K8S011",
				Category:       "kubernetes",
				Asset:          asset,
				Status:         status,
				Severity:       severity,
				Message:        fmt.Sprintf("Pod %s exposes node HostPath %s (%s).", pod.Namespace+"/"+pod.Name, volume.Path, access),
				Description:    "HostPath volumes expose parts of the Kubernetes node filesystem to a pod. Writable access can allow a workload to modify host files; read-only access still exposes host data and sensitive paths.",
				Recommendation: "Avoid HostPath volumes where possible. Prefer PersistentVolumes or other workload storage mechanisms. If HostPath is required, restrict the host path, mount it read-only, and limit access to trusted workloads.",
				Evidence: map[string]any{
					"namespace":   pod.Namespace,
					"pod":         pod.Name,
					"volume_name": volume.Name,
					"host_path":   volume.Path,
					"volume_type": volume.Type,
					"mounted":     len(mounts) > 0,
					"writable":    hasWritableMount,
					"mounts":      mounts,
				},
			})
		}
	}
}

func checkKubernetesServices(report *Report, k8s *k8sinventory.Inventory) {
	exposed := 0

	for _, service := range k8s.Services {
		reasons := make([]string, 0)

		if strings.EqualFold(service.Type, "NodePort") {
			reasons = append(reasons, "NodePort")
		}
		if strings.EqualFold(service.Type, "LoadBalancer") {
			reasons = append(reasons, "LoadBalancer")
		}
		if len(service.ExternalIPs) > 0 {
			reasons = append(reasons, "ExternalIPs")
		}

		if len(reasons) == 0 {
			continue
		}

		exposed++
		asset := service.Namespace + "/" + service.Name

		report.Add(Finding{
			ID:             "K8S007",
			Category:       "kubernetes",
			Asset:          asset,
			Status:         StatusWarning,
			Severity:       "medium",
			Message:        fmt.Sprintf("Service %s has an externally reachable service configuration (%s).", asset, strings.Join(reasons, ", ")),
			Description:    "NodePort, LoadBalancer, or ExternalIP configurations may expose workloads outside the cluster. Confirm that this exposure is intentional and protected.",
			Recommendation: "Review the service's business requirement, allowed source ranges, cloud firewall rules, and authentication controls. Prefer internal services when external access is not required.",
			Evidence: map[string]any{
				"namespace":        service.Namespace,
				"name":             service.Name,
				"type":             service.Type,
				"cluster_ip":       service.ClusterIP,
				"external_ips":     service.ExternalIPs,
				"exposure_reasons": reasons,
				"ports":            service.Ports,
			},
		})
	}

	if exposed == 0 && kubernetesResourceCollected(k8s, "services") {
		report.Add(Finding{
			ID:       "K8S007",
			Category: "kubernetes",
			Asset:    "cluster services",
			Status:   StatusPass,
			Severity: "info",
			Message:  "No NodePort, LoadBalancer, or ExternalIP services were found in the collected inventory.",
			Evidence: map[string]any{
				"checked_services": len(k8s.Services),
				"exposed_services": 0,
			},
		})
	}
}
