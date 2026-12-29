package checks

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

type awsIAMPolicyPrincipal struct {
	Kind                string
	Name                string
	ARN                 string
	Groups              []string
	InlinePolicies      []cloud.AWSIAMInlinePolicy
	AttachedPolicies    []cloud.AWSIAMAttachedPolicy
	PermissionsBoundary *cloud.AWSIAMPermissionsBoundary
}

type awsIAMUnrestrictedGrant struct {
	StatementNumbers []int
	VersionID        string
}

func checkAWSIAMUnrestrictedPolicyGrants(
	report *Report,
	assessment *cloud.AWSIAMAssessment,
) {
	if report == nil || assessment == nil {
		return
	}

	started := time.Now()
	authStatus := assessment.AuthorizationCoverage.Status
	inventoryPartial := authStatus == cloud.CoveragePartial
	if authStatus != cloud.CoverageCompleted && !inventoryPartial {
		status := CoverageStatus(authStatus)
		if status == "" {
			status = CoverageError
		}
		message := fmt.Sprintf(
			"IAM policy analysis was not run because authorization inventory coverage is %q.",
			authStatus,
		)
		if detail := strings.TrimSpace(assessment.AuthorizationCoverage.Message); detail != "" {
			message += " " + detail
		}
		completed := time.Now()
		report.AddCoverage(Coverage{
			Provider:    string(cloud.ProviderAWS),
			Category:    "iam_policy_analysis",
			Status:      status,
			Message:     message,
			StartedAt:   started,
			CompletedAt: completed,
			DurationMs:  completed.Sub(started).Milliseconds(),
		})
		return
	}

	principals := make([]awsIAMPolicyPrincipal, 0,
		len(assessment.Users)+len(assessment.Groups)+len(assessment.Roles))

	for _, user := range assessment.Users {
		principals = append(principals, awsIAMPolicyPrincipal{
			Kind: "user", Name: user.UserName, ARN: user.ARN,
			Groups:              append([]string(nil), user.Groups...),
			InlinePolicies:      user.InlinePolicies,
			AttachedPolicies:    user.AttachedPolicies,
			PermissionsBoundary: user.PermissionsBoundary,
		})
	}
	for _, group := range assessment.Groups {
		principals = append(principals, awsIAMPolicyPrincipal{
			Kind: "group", Name: group.GroupName, ARN: group.ARN,
			InlinePolicies:   group.InlinePolicies,
			AttachedPolicies: group.AttachedPolicies,
		})
	}
	for _, role := range assessment.Roles {
		principals = append(principals, awsIAMPolicyPrincipal{
			Kind: "role", Name: role.RoleName, ARN: role.ARN,
			InlinePolicies:      role.InlinePolicies,
			AttachedPolicies:    role.AttachedPolicies,
			PermissionsBoundary: role.PermissionsBoundary,
		})
	}

	var total, assessed, skipped int64
	reasons := make(map[string]int64)
	skip := func(reason string) {
		skipped++
		reasons[reason]++
	}

	for _, principal := range principals {
		for _, policy := range principal.InlinePolicies {
			total++
			if strings.TrimSpace(policy.Name) == "" {
				skip("inline policy has no name")
				continue
			}
			grant, matched, valid := awsIAMInspectPolicyDocument(policy.Document, "inline")
			if !valid {
				skip("inline policy document unavailable or invalid")
				continue
			}
			assessed++
			if matched {
				addAWSIAMUnrestrictedPolicyFinding(report, principal, "inline", policy.Name, "", grant)
			}
		}

		for _, attached := range principal.AttachedPolicies {
			total++
			arn := strings.TrimSpace(attached.ARN)
			if arn == "" {
				skip("attached managed policy has no ARN")
				continue
			}
			policy, found := awsIAMFindManagedPolicy(assessment.ManagedPolicies, arn)
			if !found {
				skip("managed policy missing or ambiguous")
				continue
			}
			version, found := awsIAMDefaultPolicyVersion(policy)
			if !found {
				skip("managed policy default version missing or ambiguous")
				continue
			}
			grant, matched, valid := awsIAMInspectPolicyDocument(version.Document, version.VersionID)
			if !valid {
				skip("managed policy document unavailable or invalid")
				continue
			}
			assessed++
			if matched {
				addAWSIAMUnrestrictedPolicyFinding(report, principal, "managed", policy.PolicyName, policy.ARN, grant)
			}
		}
	}

	status := CoverageCompleted
	message := fmt.Sprintf("Assessed %d of %d principal-policy attachments.", assessed, total)
	if inventoryPartial {
		status = CoveragePartial
		message = "Authorization inventory is partial"
		if detail := strings.TrimSpace(assessment.AuthorizationCoverage.Message); detail != "" {
			message += ": " + detail
		}
		message += fmt.Sprintf(
			" Assessed %d of %d principal-policy attachments present in the collected inventory.",
			assessed, total,
		)
	}

	if total == 0 && !inventoryPartial {
		status = CoverageNoData
		message = "Authorization inventory completed, but no inline or attached policies were available for analysis."
	} else if skipped > 0 {
		status = CoveragePartial
		if inventoryPartial {
			message += fmt.Sprintf(
				" Skipped %d of %d collected attachments because policy evidence was incomplete or invalid.",
				skipped, total,
			)
		} else {
			message = fmt.Sprintf(
				"Assessed %d of %d principal-policy attachments; skipped %d because policy evidence was incomplete or invalid.",
				assessed, total, skipped,
			)
		}
		orderedReasons := []string{
			"inline policy has no name",
			"attached managed policy has no ARN",
			"managed policy missing or ambiguous",
			"managed policy default version missing or ambiguous",
			"inline policy document unavailable or invalid",
			"managed policy document unavailable or invalid",
		}
		var details []string
		for _, reason := range orderedReasons {
			if count := reasons[reason]; count > 0 {
				details = append(details, fmt.Sprintf("%s: %d", reason, count))
			}
		}
		if len(details) > 0 {
			message += " Skipped evidence: " + strings.Join(details, "; ") + "."
		}
	}

	completed := time.Now()
	report.AddCoverage(Coverage{
		Provider:      string(cloud.ProviderAWS),
		Category:      "iam_policy_analysis",
		Status:        status,
		ResourceCount: assessed,
		Message:       message,
		StartedAt:     started,
		CompletedAt:   completed,
		DurationMs:    completed.Sub(started).Milliseconds(),
	})
}

func awsIAMFindManagedPolicy(
	policies []cloud.AWSIAMManagedPolicy,
	arn string,
) (cloud.AWSIAMManagedPolicy, bool) {
	var match cloud.AWSIAMManagedPolicy
	count := 0

	for _, policy := range policies {
		if strings.TrimSpace(policy.ARN) == arn {
			match = policy
			count++
		}
	}

	return match, count == 1
}

func awsIAMDefaultPolicyVersion(
	policy cloud.AWSIAMManagedPolicy,
) (cloud.AWSIAMPolicyVersion, bool) {
	defaultID := strings.TrimSpace(policy.DefaultVersionID)
	if defaultID == "" {
		return cloud.AWSIAMPolicyVersion{}, false
	}

	var match cloud.AWSIAMPolicyVersion
	count := 0

	for _, version := range policy.Versions {
		if version.IsDefaultVersion &&
			strings.TrimSpace(version.VersionID) == defaultID {
			match = version
			count++
		}
	}

	return match, count == 1
}

func awsIAMFindUnrestrictedGrant(
	document cloud.AWSIAMPolicyDocument,
	versionID string,
) (awsIAMUnrestrictedGrant, bool) {
	grant, matched, _ := awsIAMInspectPolicyDocument(document, versionID)
	return grant, matched
}

func awsIAMInspectPolicyDocument(
	document cloud.AWSIAMPolicyDocument,
	versionID string,
) (awsIAMUnrestrictedGrant, bool, bool) {
	if strings.TrimSpace(document.DecodeError) != "" ||
		strings.TrimSpace(document.Document) == "" {
		return awsIAMUnrestrictedGrant{}, false, false
	}

	var policy map[string]json.RawMessage
	if err := json.Unmarshal([]byte(document.Document), &policy); err != nil || policy == nil {
		return awsIAMUnrestrictedGrant{}, false, false
	}

	rawStatement, found := policy["Statement"]
	if !found {
		return awsIAMUnrestrictedGrant{}, false, false
	}

	trimmed := strings.TrimSpace(string(rawStatement))
	if trimmed == "" {
		return awsIAMUnrestrictedGrant{}, false, false
	}

	var statements []json.RawMessage
	switch trimmed[0] {
	case '{':
		statements = []json.RawMessage{rawStatement}
	case '[':
		if err := json.Unmarshal(rawStatement, &statements); err != nil || len(statements) == 0 {
			return awsIAMUnrestrictedGrant{}, false, false
		}
	default:
		return awsIAMUnrestrictedGrant{}, false, false
	}

	result := awsIAMUnrestrictedGrant{VersionID: versionID}
	for index, raw := range statements {
		var statement map[string]json.RawMessage
		if err := json.Unmarshal(raw, &statement); err != nil || statement == nil {
			return awsIAMUnrestrictedGrant{}, false, false
		}
		if !awsIAMPolicyStatementIsStructurallyValid(statement) {
			return awsIAMUnrestrictedGrant{}, false, false
		}
		if awsIAMStatementIsUnrestrictedAllow(statement) {
			result.StatementNumbers = append(result.StatementNumbers, index+1)
		}
	}

	return result, len(result.StatementNumbers) > 0, true
}

func awsIAMPolicyStatementIsStructurallyValid(
	statement map[string]json.RawMessage,
) bool {
	var effect string
	if err := json.Unmarshal(statement["Effect"], &effect); err != nil ||
		(effect != "Allow" && effect != "Deny") {
		return false
	}

	_, hasAction := statement["Action"]
	_, hasNotAction := statement["NotAction"]
	if hasAction == hasNotAction {
		return false
	}
	actionField := "Action"
	if hasNotAction {
		actionField = "NotAction"
	}
	if !awsIAMPolicyStringOrArrayIsValid(statement[actionField]) {
		return false
	}

	_, hasResource := statement["Resource"]
	_, hasNotResource := statement["NotResource"]
	if hasResource == hasNotResource {
		return false
	}
	resourceField := "Resource"
	if hasNotResource {
		resourceField = "NotResource"
	}
	if !awsIAMPolicyStringOrArrayIsValid(statement[resourceField]) {
		return false
	}

	if raw, found := statement["Condition"]; found {
		var condition map[string]json.RawMessage
		if err := json.Unmarshal(raw, &condition); err != nil || condition == nil {
			return false
		}
	}

	return true
}

func awsIAMPolicyStringOrArrayIsValid(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return strings.TrimSpace(single) != ""
	}

	var values []string
	if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 {
		return false
	}
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}

func awsIAMStatementIsUnrestrictedAllow(
	statement map[string]json.RawMessage,
) bool {
	var effect string
	if err := json.Unmarshal(statement["Effect"], &effect); err != nil ||
		effect != "Allow" {
		return false
	}

	// This detector intentionally does not interpret negated policy elements.
	if awsIAMPolicyFieldPresent(statement, "NotAction") ||
		awsIAMPolicyFieldPresent(statement, "NotResource") ||
		awsIAMPolicyFieldPresent(statement, "Condition") {
		return false
	}

	return awsIAMPolicyValueIsWildcard(statement["Action"]) &&
		awsIAMPolicyValueIsWildcard(statement["Resource"])
}

func awsIAMPolicyFieldPresent(
	statement map[string]json.RawMessage,
	field string,
) bool {
	raw, found := statement[field]
	if !found {
		return false
	}

	return strings.TrimSpace(string(raw)) != "" &&
		strings.TrimSpace(string(raw)) != "null"
}

func awsIAMPolicyValueIsWildcard(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return strings.TrimSpace(single) == "*"
	}

	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return false
	}

	for _, value := range values {
		if strings.TrimSpace(value) == "*" {
			return true
		}
	}

	return false
}

func addAWSIAMUnrestrictedPolicyFinding(
	report *Report,
	principal awsIAMPolicyPrincipal,
	policyType string,
	policyName string,
	policyARN string,
	grant awsIAMUnrestrictedGrant,
) {
	asset := strings.TrimSpace(principal.ARN)
	if asset == "" {
		asset = strings.TrimSpace(principal.Name)
	}
	if asset == "" {
		asset = "unknown-" + principal.Kind
	}

	message := fmt.Sprintf(
		"%s %q has an unconditional Action \"*\" and Resource \"*\" Allow statement in policy %q.",
		principal.Kind,
		principal.Name,
		policyName,
	)

	attachmentSource := "direct_managed_policy_attachment"
	if policyType == "inline" {
		attachmentSource = "principal_inline_policy"
	}

	evidence := map[string]any{
		"attachment_source":  attachmentSource,
		"principal_type":     principal.Kind,
		"principal_name":     principal.Name,
		"principal_arn":      principal.ARN,
		"policy_type":        policyType,
		"policy_name":        policyName,
		"policy_arn":         policyARN,
		"policy_version_id":  grant.VersionID,
		"statement_numbers":  grant.StatementNumbers,
		"effect":             "Allow",
		"actions":            []string{"*"},
		"resources":          []string{"*"},
		"has_condition":      false,
		"unrestricted_grant": true,
	}

	if principal.Kind == "user" && len(principal.Groups) > 0 {
		evidence["principal_groups"] = append([]string(nil), principal.Groups...)
	}

	if principal.PermissionsBoundary != nil {
		evidence["permissions_boundary_arn"] = principal.PermissionsBoundary.ARN
	}

	report.Add(Finding{
		ID:       "AWS-IAM004",
		Source:   "aws",
		Category: "identity_security",
		Asset:    asset,
		Status:   StatusWarning,
		Severity: "high",
		Message:  message,
		Description: "The collected IAM policy document contains an unconditional Allow statement " +
			"with Action=\"*\" and Resource=\"*\". This is an unrestricted administrative grant " +
			"in the policy document. It does not, by itself, establish the principal's effective permissions.",
		Recommendation: "Review whether this principal requires unrestricted administrative permissions. " +
			"Where possible, replace Action=\"*\" and Resource=\"*\" with explicitly required actions " +
			"and resource scopes. Review the principal's complete permission context before changing access.",
		Evidence: evidence,
		Explanation: &FindingExplanation{
			WhyItMatters: "An unrestricted Allow statement can authorize broad AWS operations and increase " +
				"the potential impact of compromised credentials.",
			TechnicalExplanation: "The identified policy statement explicitly contains Effect=Allow, " +
				"Action=\"*\", and Resource=\"*\", without a Condition, NotAction, or NotResource.",
			BusinessImpact: "If effective permissions permit the grant, compromise of this identity could " +
				"expose or disrupt a broad range of account resources.",
			ImpactConfidence: "potential",
			RemediationRationale: "Restricting permissions to required actions and resources reduces the " +
				"potential blast radius while preserving necessary operational access.",
		},
	})
}
