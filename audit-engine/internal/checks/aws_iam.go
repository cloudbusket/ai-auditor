package checks

import (
	"fmt"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

// RunAWSIAMChecks evaluates authorization documents and credential-report
// evidence independently. Each check family requires its own complete evidence.
func RunAWSIAMChecks(report *Report, assessment *cloud.AWSIAMAssessment) {
	if report == nil || assessment == nil {
		return
	}
	if assessment.Provider != cloud.ProviderAWS {
		return
	}

	checkAWSIAMUnrestrictedPolicyGrants(report, assessment)

	if assessment.CredentialReportCoverage.Status != cloud.CoverageCompleted {
		return
	}
	if assessment.CredentialReport == nil ||
		assessment.CredentialReport.Freshness.Status != cloud.AWSIAMEvidenceFreshnessFresh {
		return
	}

	for _, identity := range assessment.CredentialReport.Users {
		if isAWSIAMRootIdentity(identity) {
			checkAWSIAMRootMFA(report, identity)
			checkAWSIAMRootAccessKeys(report, identity)
			continue
		}

		checkAWSIAMUserMFA(report, identity)
	}
}

func isAWSIAMRootIdentity(identity cloud.AWSIAMCredentialIdentity) bool {
	userName := strings.TrimSpace(identity.UserName)
	arn := strings.TrimSpace(identity.ARN)

	return strings.EqualFold(userName, "<root_account>") ||
		strings.HasSuffix(strings.ToLower(arn), ":root")
}

func awsIAMRootAsset(identity cloud.AWSIAMCredentialIdentity) string {
	if arn := strings.TrimSpace(identity.ARN); arn != "" {
		return arn
	}
	return "root"
}

func awsIAMBoolean(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func checkAWSIAMRootMFA(report *Report, identity cloud.AWSIAMCredentialIdentity) {
	mfa, known := awsIAMBoolean(identity.MFAActive)
	if !known || mfa {
		return
	}

	report.Add(Finding{
		ID:       "AWS-IAM001",
		Source:   "aws",
		Category: "identity_security",
		Asset:    awsIAMRootAsset(identity),
		Status:   StatusCritical,
		Severity: "critical",
		Message:  "AWS account root user does not have MFA enabled.",
		Description: "The AWS credential report explicitly reports MFA as inactive " +
			"for the root account. Root credentials have account-wide authority.",
		Recommendation: "Enable a phishing-resistant MFA method for the root user. " +
			"Protect recovery mechanisms and avoid using root credentials for routine operations.",
		Evidence: map[string]any{
			"user_name":  identity.UserName,
			"arn":        identity.ARN,
			"mfa_active": identity.MFAActive,
		},
		Explanation: &FindingExplanation{
			WhyItMatters: "Without MFA, compromise of the root password can expose the entire AWS account.",
			TechnicalExplanation: "The credential report explicitly records mfa_active=false " +
				"for the root identity.",
			BusinessImpact:   "An attacker obtaining root credentials could take control of account resources and security settings.",
			ImpactConfidence: "high",
			RemediationRationale: "MFA adds an independent authentication factor and reduces the risk " +
				"of account takeover through password compromise.",
		},
	})
}

func checkAWSIAMRootAccessKeys(report *Report, identity cloud.AWSIAMCredentialIdentity) {
	for index, value := range []string{
		identity.AccessKey1Active,
		identity.AccessKey2Active,
	} {
		active, known := awsIAMBoolean(value)
		if !known || !active {
			continue
		}

		keyNumber := index + 1
		rotated := identity.AccessKey1LastRotated
		if keyNumber == 2 {
			rotated = identity.AccessKey2LastRotated
		}

		report.Add(Finding{
			ID:       "AWS-IAM002",
			Source:   "aws",
			Category: "identity_security",
			Asset:    awsIAMRootAsset(identity),
			Status:   StatusCritical,
			Severity: "critical",
			Message: fmt.Sprintf(
				"AWS account root user has active access key %d.",
				keyNumber,
			),
			Description: "The credential report confirms an active access key associated " +
				"with the root identity. Root access keys allow programmatic account-level access.",
			Recommendation: "Avoid root access keys. Review dependencies and remove the root access key " +
				"after migrating required automation to a dedicated least-privilege IAM role.",
			Evidence: map[string]any{
				"user_name":               identity.UserName,
				"arn":                     identity.ARN,
				"access_key_number":       keyNumber,
				"access_key_active":       value,
				"access_key_last_rotated": rotated,
			},
			Explanation: &FindingExplanation{
				WhyItMatters: "A root access key can provide programmatic access with account-wide authority.",
				TechnicalExplanation: "The credential report explicitly marks the root user's " +
					"access_key_active field as true.",
				BusinessImpact:   "Exposure of this key could enable broad unauthorized changes to the AWS account.",
				ImpactConfidence: "high",
				RemediationRationale: "Removing root access keys eliminates a high-impact credential " +
					"and encourages use of scoped identities.",
			},
		})
	}
}

func checkAWSIAMUserMFA(report *Report, identity cloud.AWSIAMCredentialIdentity) {
	passwordEnabled, passwordKnown := awsIAMBoolean(identity.PasswordEnabled)
	if !passwordKnown || !passwordEnabled {
		return
	}

	mfa, mfaKnown := awsIAMBoolean(identity.MFAActive)
	if !mfaKnown || mfa {
		return
	}

	asset := identity.UserName
	if asset == "" {
		asset = identity.ARN
	}

	report.Add(Finding{
		ID:       "AWS-IAM003",
		Source:   "aws",
		Category: "identity_security",
		Asset:    asset,
		Status:   StatusWarning,
		Severity: "high",
		Message: fmt.Sprintf(
			"IAM user %q has console password access but MFA is disabled.",
			identity.UserName,
		),
		Description: "The credential report confirms that this IAM user has a console password " +
			"and explicitly reports MFA as inactive.",
		Recommendation: "Enable MFA for this IAM user. Prefer phishing-resistant MFA where supported, " +
			"and review whether the user still requires console access.",
		Evidence: map[string]any{
			"user_name":        identity.UserName,
			"arn":              identity.ARN,
			"password_enabled": identity.PasswordEnabled,
			"mfa_active":       identity.MFAActive,
		},
		Explanation: &FindingExplanation{
			WhyItMatters: "Console password access without MFA increases the risk of account compromise.",
			TechnicalExplanation: "The credential report explicitly records password_enabled=true " +
				"and mfa_active=false for this IAM user.",
			BusinessImpact:       "A compromised password could allow unauthorized access to AWS resources within the user's permissions.",
			ImpactConfidence:     "high",
			RemediationRationale: "MFA adds a second authentication factor and reduces reliance on password security alone.",
		},
	})
}
