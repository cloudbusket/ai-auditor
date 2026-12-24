package checks

import (
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

// kubernetesRBACContextAssessment describes provenance and permission context
// without treating Kubernetes bootstrap metadata as proof of safety.
func kubernetesRBACContextAssessment(
	bindingMetadata map[string]any,
	roleMetadata map[string]any,
	bindingKind string,
	subjects []k8sinventory.RBACSubject,
	roleResolved bool,
	rules []k8sinventory.RBACPolicyRule,
) map[string]any {
	bindingProvenance := kubernetesRBACMetadataClassification(bindingMetadata)
	roleProvenance := kubernetesRBACMetadataClassification(roleMetadata)

	provenanceRelationship := "incomplete_provenance"
	switch {
	case bindingProvenance == "metadata_unavailable" ||
		roleProvenance == "metadata_unavailable":
		provenanceRelationship = "incomplete_provenance"
	case bindingProvenance == "bootstrap_managed" &&
		roleProvenance == "bootstrap_managed":
		provenanceRelationship = "both_bootstrap_managed"
	case bindingProvenance == "bootstrap_managed" ||
		roleProvenance == "bootstrap_managed":
		provenanceRelationship = "mixed_provenance"
	case bindingProvenance == "not_bootstrap_marked" &&
		roleProvenance == "not_bootstrap_marked":
		provenanceRelationship = "both_not_bootstrap_marked"
	}

	systemMastersSubjects := make([]map[string]string, 0)
	for _, subject := range subjects {
		if subject.Kind == "Group" && subject.Name == "system:masters" {
			systemMastersSubjects = append(systemMastersSubjects, map[string]string{
				"kind": subject.Kind,
				"name": subject.Name,
			})
		}
	}

	roleResolution := "unresolved"
	permissionContext := "unknown"
	interpretation := "The referenced role's effective permissions could not be verified. Review collection status and role resolution before drawing conclusions."
	reviewRequired := true

	switch {
	case !roleResolved:
		// Keep the unresolved state explicit.
	case len(rules) == 0:
		roleResolution = "resolved_no_rules"
		permissionContext = "no_declared_rules"
		interpretation = "The referenced role was collected but contains no declared policy rules. The binding remains present, but unrestricted effective permissions were not established by the collected role."
	case roleResolved:
		roleResolution = "resolved_with_rules"
		switch provenanceRelationship {
		case "both_bootstrap_managed":
			permissionContext = "bootstrap_provenance_unverified"
			interpretation = "Both objects carry Kubernetes bootstrap provenance. This does not prove that their permissions are unchanged or appropriate; review the actual rules, binding scope, and subjects."
		case "mixed_provenance":
			permissionContext = "mixed_provenance"
			interpretation = "The binding and role have different bootstrap provenance. Review which object has non-bootstrap provenance and verify that the relationship and granted permissions are intentional."
		case "both_not_bootstrap_marked":
			permissionContext = "non_bootstrap_marked"
			interpretation = "Neither object carries the Kubernetes bootstrap marker. The objects are not marked as Kubernetes bootstrap-managed. Verify their owner, purpose, scope, and subjects; absence of the marker does not establish who created them."
		default:
			permissionContext = "unknown"
			interpretation = "The role's rules were collected, but object provenance is incomplete. Review the actual permissions, binding scope, and subjects; do not infer that the grant is platform-managed."
		}
	}

	systemMastersPresent := len(systemMastersSubjects) > 0
	if systemMastersPresent {
		interpretation += " The binding includes Group system:masters, a privileged Kubernetes administrative group. This is not automatically safe because of bootstrap provenance; verify the subjects, binding scope, and effective permissions."
	}

	return map[string]any{
		"binding_provenance":                 bindingProvenance,
		"role_provenance":                    roleProvenance,
		"provenance_relationship":            provenanceRelationship,
		"role_resolution":                    roleResolution,
		"effective_rule_count":               len(rules),
		"permission_context":                 permissionContext,
		"system_masters_subjects":            systemMastersSubjects,
		"system_masters_subject_count":       len(systemMastersSubjects),
		"system_masters_is_privileged_group": systemMastersPresent,
		"risk_interpretation":                interpretation,
		"review_required":                    reviewRequired,
		"binding_kind":                       bindingKind,
	}
}

func kubernetesRBACMetadataClassification(metadata map[string]any) string {
	if metadata == nil {
		return "metadata_unavailable"
	}

	classification, ok := metadata["classification"].(string)
	if !ok || classification == "" {
		return "metadata_unavailable"
	}

	switch classification {
	case "bootstrap_managed", "not_bootstrap_marked":
		return classification
	default:
		return "metadata_unavailable"
	}
}

func kubernetesRBACContextSummary(context map[string]any) string {
	interpretation, ok := context["risk_interpretation"].(string)
	if !ok || interpretation == "" {
		return "RBAC permission context could not be determined."
	}

	return interpretation
}
