package checks

import "github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"

// CompactIAMPolicyHistory returns a report copy with non-default managed-policy
// documents omitted. Policy version metadata and all default-version documents
// remain available. The source report and its IAM assessment are not modified.
func CompactIAMPolicyHistory(report Report) Report {
	compact := report
	if report.AWSIAMAssessment == nil {
		return compact
	}

	assessment := *report.AWSIAMAssessment
	assessment.ManagedPolicies = append(
		assessment.ManagedPolicies[:0:0],
		report.AWSIAMAssessment.ManagedPolicies...,
	)

	for i := range assessment.ManagedPolicies {
		policy := &assessment.ManagedPolicies[i]
		policy.Versions = append([]cloud.AWSIAMPolicyVersion(nil), policy.Versions...)

		for j := range policy.Versions {
			version := &policy.Versions[j]
			isDefault := version.IsDefaultVersion ||
				(policy.DefaultVersionID != "" &&
					version.VersionID == policy.DefaultVersionID)

			if !isDefault {
				version.Document = cloud.AWSIAMPolicyDocument{}
			}
		}
	}

	compact.AWSIAMAssessment = &assessment
	return compact
}
