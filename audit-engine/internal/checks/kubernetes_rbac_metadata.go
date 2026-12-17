package checks

import k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"

const (
	kubernetesRBACBootstrapLabel       = "kubernetes.io/bootstrapping"
	kubernetesRBACBootstrapValue       = "rbac-defaults"
	kubernetesRBACAutoupdateAnnotation = "rbac.authorization.kubernetes.io/autoupdate"
)

func kubernetesRBACObjectClassification(
	labels map[string]string,
	annotations map[string]string,
	metadataCollected bool,
) map[string]any {
	metadataStatus := "metadata_unavailable"
	classification := "metadata_unavailable"
	bootstrapLabel := ""
	autoupdateAnnotation := ""

	if metadataCollected {
		metadataStatus = "collected"
		classification = "not_bootstrap_marked"

		bootstrapLabel = labels[kubernetesRBACBootstrapLabel]
		autoupdateAnnotation = annotations[kubernetesRBACAutoupdateAnnotation]

		if bootstrapLabel == kubernetesRBACBootstrapValue {
			classification = "bootstrap_managed"
		}
	}

	return map[string]any{
		"metadata_status":       metadataStatus,
		"classification":        classification,
		"bootstrap_label":       bootstrapLabel,
		"bootstrap_managed":     metadataCollected && bootstrapLabel == kubernetesRBACBootstrapValue,
		"autoupdate_annotation": autoupdateAnnotation,
		"autoupdate_enabled":    metadataCollected && autoupdateAnnotation == "true",
	}
}

func kubernetesRBACRoleObjectClassification(
	k8s *k8sinventory.Inventory,
	roleRef k8sinventory.RBACRoleRef,
	namespace string,
) map[string]any {
	if k8s == nil {
		return kubernetesRBACObjectClassification(nil, nil, false)
	}

	switch roleRef.Kind {
	case "Role":
		if namespace == "" || !kubernetesResourceCollected(k8s, "roles") {
			return kubernetesRBACObjectClassification(nil, nil, false)
		}
		for _, role := range k8s.Roles {
			if role.Name == roleRef.Name && role.Namespace == namespace {
				return kubernetesRBACObjectClassification(
					role.Labels, role.Annotations, role.MetadataCollected,
				)
			}
		}
	case "ClusterRole":
		if !kubernetesResourceCollected(k8s, "cluster_roles") {
			return kubernetesRBACObjectClassification(nil, nil, false)
		}
		for _, role := range k8s.ClusterRoles {
			if role.Name == roleRef.Name {
				return kubernetesRBACObjectClassification(
					role.Labels, role.Annotations, role.MetadataCollected,
				)
			}
		}
	}

	return kubernetesRBACObjectClassification(nil, nil, false)
}
