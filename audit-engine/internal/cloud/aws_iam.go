package cloud

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// AWSIAMAPI defines the read-only IAM operations used by the collector.
type AWSIAMAPI interface {
	GetAccountAuthorizationDetails(
		ctx context.Context,
		params *iam.GetAccountAuthorizationDetailsInput,
		optFns ...func(*iam.Options),
	) (*iam.GetAccountAuthorizationDetailsOutput, error)

	GetAccountSummary(
		ctx context.Context,
		params *iam.GetAccountSummaryInput,
		optFns ...func(*iam.Options),
	) (*iam.GetAccountSummaryOutput, error)
	GenerateCredentialReport(
		ctx context.Context,
		params *iam.GenerateCredentialReportInput,
		optFns ...func(*iam.Options),
	) (*iam.GenerateCredentialReportOutput, error)

	GetCredentialReport(
		ctx context.Context,
		params *iam.GetCredentialReportInput,
		optFns ...func(*iam.Options),
	) (*iam.GetCredentialReportOutput, error)

	GetAccountPasswordPolicy(
		ctx context.Context,
		params *iam.GetAccountPasswordPolicyInput,
		optFns ...func(*iam.Options),
	) (*iam.GetAccountPasswordPolicyOutput, error)
}

// AWSIAMCollector retrieves account-wide IAM authorization evidence.
type AWSIAMCollector struct {
	Client    AWSIAMAPI
	STSClient AWSSTSAPI
	PageSize  int32
}

// AWSIAMAssessment keeps authorization details and account summary independent.
type AWSIAMAssessment struct {
	Provider                 Provider                `json:"provider"`
	AccountID                string                  `json:"account_id"`
	Status                   CoverageStatus          `json:"status"`
	IdentityCoverage         Coverage                `json:"identity_coverage"`
	Users                    []AWSIAMUser            `json:"users"`
	Groups                   []AWSIAMGroup           `json:"groups"`
	Roles                    []AWSIAMRole            `json:"roles"`
	ManagedPolicies          []AWSIAMManagedPolicy   `json:"managed_policies"`
	AccountSummary           map[string]int32        `json:"account_summary,omitempty"`
	AccountSummaryAvailable  bool                    `json:"account_summary_available"`
	AuthorizationCoverage    Coverage                `json:"authorization_coverage"`
	SummaryCoverage          Coverage                `json:"summary_coverage"`
	CredentialReport         *AWSIAMCredentialReport `json:"credential_report,omitempty"`
	PasswordPolicy           *AWSIAMPasswordPolicy   `json:"password_policy,omitempty"`
	CredentialReportCoverage Coverage                `json:"credential_report_coverage"`
	PasswordPolicyCoverage   Coverage                `json:"password_policy_coverage"`
}

// AWSIAMCredentialReport preserves the AWS credential report and its source metadata.
type AWSIAMCredentialReport struct {
	GeneratedAt *time.Time                 `json:"generated_at,omitempty"`
	Freshness   AWSIAMEvidenceFreshness    `json:"freshness"`
	Users       []AWSIAMCredentialIdentity `json:"users"`
}

type AWSIAMEvidenceFreshnessStatus string

const (
	AWSIAMEvidenceFreshnessFresh   AWSIAMEvidenceFreshnessStatus = "fresh"
	AWSIAMEvidenceFreshnessStale   AWSIAMEvidenceFreshnessStatus = "stale"
	AWSIAMEvidenceFreshnessUnknown AWSIAMEvidenceFreshnessStatus = "unknown"

	awsIAMCredentialReportMaxAge = 4 * time.Hour
)

type AWSIAMEvidenceFreshness struct {
	Status        AWSIAMEvidenceFreshnessStatus `json:"status"`
	AgeSeconds    int64                         `json:"age_seconds"`
	MaxAgeSeconds int64                         `json:"max_age_seconds"`
	EvaluatedAt   time.Time                     `json:"evaluated_at"`
}

func assessAWSIAMEvidenceFreshness(
	generatedAt *time.Time,
	evaluatedAt time.Time,
	maxAge time.Duration,
) AWSIAMEvidenceFreshness {
	freshness := AWSIAMEvidenceFreshness{
		Status:      AWSIAMEvidenceFreshnessUnknown,
		EvaluatedAt: evaluatedAt.UTC(),
	}
	if maxAge > 0 {
		freshness.MaxAgeSeconds = int64(maxAge.Seconds())
	}
	if generatedAt == nil || generatedAt.IsZero() ||
		evaluatedAt.IsZero() || maxAge <= 0 {
		return freshness
	}

	age := evaluatedAt.Sub(*generatedAt)
	if age < 0 {
		return freshness
	}

	freshness.AgeSeconds = int64(age.Seconds())
	if age <= maxAge {
		freshness.Status = AWSIAMEvidenceFreshnessFresh
	} else {
		freshness.Status = AWSIAMEvidenceFreshnessStale
	}
	return freshness
}

// AWSIAMCredentialIdentity preserves one credential-report row, including the root account.
type AWSIAMCredentialIdentity struct {
	UserName                  string `json:"user_name"`
	ARN                       string `json:"arn,omitempty"`
	UserCreationTime          string `json:"user_creation_time,omitempty"`
	PasswordEnabled           string `json:"password_enabled,omitempty"`
	PasswordLastUsed          string `json:"password_last_used,omitempty"`
	PasswordLastChanged       string `json:"password_last_changed,omitempty"`
	PasswordNextRotation      string `json:"password_next_rotation,omitempty"`
	MFAActive                 string `json:"mfa_active,omitempty"`
	AccessKey1Active          string `json:"access_key_1_active,omitempty"`
	AccessKey1LastRotated     string `json:"access_key_1_last_rotated,omitempty"`
	AccessKey1LastUsedDate    string `json:"access_key_1_last_used_date,omitempty"`
	AccessKey1LastUsedRegion  string `json:"access_key_1_last_used_region,omitempty"`
	AccessKey1LastUsedService string `json:"access_key_1_last_used_service,omitempty"`
	AccessKey2Active          string `json:"access_key_2_active,omitempty"`
	AccessKey2LastRotated     string `json:"access_key_2_last_rotated,omitempty"`
	AccessKey2LastUsedDate    string `json:"access_key_2_last_used_date,omitempty"`
	AccessKey2LastUsedRegion  string `json:"access_key_2_last_used_region,omitempty"`
	AccessKey2LastUsedService string `json:"access_key_2_last_used_service,omitempty"`
	Cert1Active               string `json:"cert_1_active,omitempty"`
	Cert2Active               string `json:"cert_2_active,omitempty"`
}

// AWSIAMPasswordPolicy preserves the account password-policy settings returned by IAM.
type AWSIAMPasswordPolicy struct {
	Present                    bool   `json:"present"`
	AllowUsersToChangePassword bool   `json:"allow_users_to_change_password"`
	ExpirePasswords            bool   `json:"expire_passwords"`
	HardExpiry                 *bool  `json:"hard_expiry,omitempty"`
	MaxPasswordAge             *int32 `json:"max_password_age,omitempty"`
	MinimumPasswordLength      *int32 `json:"minimum_password_length,omitempty"`
	PasswordReusePrevention    *int32 `json:"password_reuse_prevention,omitempty"`
	RequireLowercaseCharacters bool   `json:"require_lowercase_characters"`
	RequireNumbers             bool   `json:"require_numbers"`
	RequireSymbols             bool   `json:"require_symbols"`
	RequireUppercaseCharacters bool   `json:"require_uppercase_characters"`
}

// parseAWSIAMCredentialReport validates and parses the CSV returned by IAM.
func parseAWSIAMCredentialReport(content []byte, generatedAt *time.Time) (*AWSIAMCredentialReport, error) {
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, fmt.Errorf("IAM credential report is empty")
	}

	reader := csv.NewReader(bytes.NewReader(content))
	reader.FieldsPerRecord = -1

	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse IAM credential report CSV: %w", err)
	}
	if len(records) < 1 {
		return nil, fmt.Errorf("IAM credential report has no header")
	}

	required := []string{
		"user", "arn", "user_creation_time", "password_enabled",
		"password_last_used", "password_last_changed", "password_next_rotation",
		"mfa_active", "access_key_1_active", "access_key_1_last_rotated",
		"access_key_1_last_used_date", "access_key_1_last_used_region",
		"access_key_1_last_used_service", "access_key_2_active",
		"access_key_2_last_rotated", "access_key_2_last_used_date",
		"access_key_2_last_used_region", "access_key_2_last_used_service",
		"cert_1_active", "cert_2_active",
	}

	indexes := make(map[string]int, len(records[0]))
	for i, column := range records[0] {
		name := strings.TrimSpace(column)
		if name == "" {
			return nil, fmt.Errorf("IAM credential report contains an empty column name")
		}
		if _, exists := indexes[name]; exists {
			return nil, fmt.Errorf("IAM credential report contains duplicate column %q", name)
		}
		indexes[name] = i
	}
	for _, name := range required {
		if _, exists := indexes[name]; !exists {
			return nil, fmt.Errorf("IAM credential report is missing required column %q", name)
		}
	}

	report := &AWSIAMCredentialReport{
		GeneratedAt: generatedAt,
		Users:       make([]AWSIAMCredentialIdentity, 0, len(records)-1),
	}

	for rowNumber, row := range records[1:] {
		if len(row) != len(records[0]) {
			return nil, fmt.Errorf(
				"IAM credential report row %d has %d fields; expected %d",
				rowNumber+2, len(row), len(records[0]),
			)
		}

		value := func(name string) string {
			return strings.TrimSpace(row[indexes[name]])
		}

		userName := value("user")
		if userName == "" {
			return nil, fmt.Errorf("IAM credential report row %d has an empty user", rowNumber+2)
		}

		report.Users = append(report.Users, AWSIAMCredentialIdentity{
			UserName:                  userName,
			ARN:                       value("arn"),
			UserCreationTime:          value("user_creation_time"),
			PasswordEnabled:           value("password_enabled"),
			PasswordLastUsed:          value("password_last_used"),
			PasswordLastChanged:       value("password_last_changed"),
			PasswordNextRotation:      value("password_next_rotation"),
			MFAActive:                 value("mfa_active"),
			AccessKey1Active:          value("access_key_1_active"),
			AccessKey1LastRotated:     value("access_key_1_last_rotated"),
			AccessKey1LastUsedDate:    value("access_key_1_last_used_date"),
			AccessKey1LastUsedRegion:  value("access_key_1_last_used_region"),
			AccessKey1LastUsedService: value("access_key_1_last_used_service"),
			AccessKey2Active:          value("access_key_2_active"),
			AccessKey2LastRotated:     value("access_key_2_last_rotated"),
			AccessKey2LastUsedDate:    value("access_key_2_last_used_date"),
			AccessKey2LastUsedRegion:  value("access_key_2_last_used_region"),
			AccessKey2LastUsedService: value("access_key_2_last_used_service"),
			Cert1Active:               value("cert_1_active"),
			Cert2Active:               value("cert_2_active"),
		})
	}

	return report, nil
}

const (
	awsIAMCredentialReportPollAttempts = 15
	awsIAMCredentialReportPollInterval = 2 * time.Second
)

func (c *AWSIAMCollector) collectCredentialReport(
	ctx context.Context,
) (*AWSIAMCredentialReport, error) {
	for attempt := 0; attempt < awsIAMCredentialReportPollAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("generate IAM credential report: %w", err)
		}

		generated, err := c.Client.GenerateCredentialReport(
			ctx, &iam.GenerateCredentialReportInput{},
		)
		if err != nil {
			return nil, fmt.Errorf("generate IAM credential report: %w", err)
		}
		if generated == nil {
			return nil, fmt.Errorf("IAM GenerateCredentialReport returned a nil response")
		}

		switch generated.State {
		case iamtypes.ReportStateTypeComplete:
			return c.getCredentialReport(
				ctx,
				awsIAMCredentialReportPollAttempts,
				awsIAMCredentialReportPollInterval,
			)
		case iamtypes.ReportStateTypeStarted, iamtypes.ReportStateTypeInprogress:
			if attempt == awsIAMCredentialReportPollAttempts-1 {
				break
			}
			timer := time.NewTimer(awsIAMCredentialReportPollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, fmt.Errorf("wait for IAM credential report generation: %w", ctx.Err())
			case <-timer.C:
			}
			continue
		default:
			return nil, fmt.Errorf("IAM credential report has unexpected state %q", generated.State)
		}
		break
	}

	return nil, fmt.Errorf(
		"IAM credential report generation did not complete after %d attempts",
		awsIAMCredentialReportPollAttempts,
	)
}

func (c *AWSIAMCollector) getCredentialReport(
	ctx context.Context,
	maxAttempts int,
	interval time.Duration,
) (*AWSIAMCredentialReport, error) {
	if maxAttempts < 1 {
		return nil, fmt.Errorf("IAM credential report polling requires at least one attempt")
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("retrieve IAM credential report: %w", err)
		}

		output, err := c.Client.GetCredentialReport(
			ctx, &iam.GetCredentialReportInput{},
		)
		if err == nil {
			if output == nil {
				return nil, fmt.Errorf("IAM GetCredentialReport returned a nil response")
			}
			if output.GeneratedTime == nil {
				return nil, fmt.Errorf("IAM GetCredentialReport returned no generation timestamp")
			}
			report, parseErr := parseAWSIAMCredentialReport(output.Content, output.GeneratedTime)
			if parseErr != nil {
				return nil, parseErr
			}
			if len(report.Users) == 0 {
				return nil, fmt.Errorf("IAM credential report contains no identity rows")
			}
			return report, nil
		}

		var notPresent *iamtypes.CredentialReportNotPresentException
		if !errors.As(err, &notPresent) {
			return nil, fmt.Errorf("retrieve IAM credential report: %w", err)
		}
		lastErr = err

		if attempt == maxAttempts-1 {
			break
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("wait for IAM credential report: %w", ctx.Err())
		case <-timer.C:
		}
	}

	return nil, fmt.Errorf(
		"IAM credential report was not available after %d attempts: %w",
		maxAttempts, lastErr,
	)
}

func (c *AWSIAMCollector) collectPasswordPolicy(
	ctx context.Context,
) (*AWSIAMPasswordPolicy, error) {
	output, err := c.Client.GetAccountPasswordPolicy(
		ctx, &iam.GetAccountPasswordPolicyInput{},
	)
	if err != nil {
		var notFound *iamtypes.NoSuchEntityException
		if errors.As(err, &notFound) {
			return &AWSIAMPasswordPolicy{Present: false}, nil
		}
		return nil, fmt.Errorf("retrieve IAM account password policy: %w", err)
	}
	if output == nil || output.PasswordPolicy == nil {
		return nil, fmt.Errorf("IAM GetAccountPasswordPolicy returned no password policy")
	}

	policy := output.PasswordPolicy
	return &AWSIAMPasswordPolicy{
		Present:                    true,
		AllowUsersToChangePassword: policy.AllowUsersToChangePassword,
		ExpirePasswords:            policy.ExpirePasswords,
		HardExpiry:                 policy.HardExpiry,
		MaxPasswordAge:             policy.MaxPasswordAge,
		MinimumPasswordLength:      policy.MinimumPasswordLength,
		PasswordReusePrevention:    policy.PasswordReusePrevention,
		RequireLowercaseCharacters: policy.RequireLowercaseCharacters,
		RequireNumbers:             policy.RequireNumbers,
		RequireSymbols:             policy.RequireSymbols,
		RequireUppercaseCharacters: policy.RequireUppercaseCharacters,
	}, nil
}

// AWSIAMUser is normalized IAM user evidence.
type AWSIAMUser struct {
	UserID              string                     `json:"user_id,omitempty"`
	UserName            string                     `json:"user_name,omitempty"`
	ARN                 string                     `json:"arn,omitempty"`
	Path                string                     `json:"path,omitempty"`
	CreateDate          *time.Time                 `json:"create_date,omitempty"`
	Groups              []string                   `json:"groups,omitempty"`
	AttachedPolicies    []AWSIAMAttachedPolicy     `json:"attached_policies,omitempty"`
	InlinePolicies      []AWSIAMInlinePolicy       `json:"inline_policies,omitempty"`
	PermissionsBoundary *AWSIAMPermissionsBoundary `json:"permissions_boundary,omitempty"`
}

// AWSIAMGroup is normalized IAM group evidence.
type AWSIAMGroup struct {
	GroupID          string                 `json:"group_id,omitempty"`
	GroupName        string                 `json:"group_name,omitempty"`
	ARN              string                 `json:"arn,omitempty"`
	Path             string                 `json:"path,omitempty"`
	CreateDate       *time.Time             `json:"create_date,omitempty"`
	AttachedPolicies []AWSIAMAttachedPolicy `json:"attached_policies,omitempty"`
	InlinePolicies   []AWSIAMInlinePolicy   `json:"inline_policies,omitempty"`
}

// AWSIAMRole is normalized IAM role and trust-policy evidence.
type AWSIAMRole struct {
	RoleID              string                     `json:"role_id,omitempty"`
	RoleName            string                     `json:"role_name,omitempty"`
	ARN                 string                     `json:"arn,omitempty"`
	Path                string                     `json:"path,omitempty"`
	CreateDate          *time.Time                 `json:"create_date,omitempty"`
	LastUsedDate        *time.Time                 `json:"last_used_date,omitempty"`
	LastUsedRegion      string                     `json:"last_used_region,omitempty"`
	TrustPolicy         AWSIAMPolicyDocument       `json:"trust_policy"`
	AttachedPolicies    []AWSIAMAttachedPolicy     `json:"attached_policies,omitempty"`
	InlinePolicies      []AWSIAMInlinePolicy       `json:"inline_policies,omitempty"`
	PermissionsBoundary *AWSIAMPermissionsBoundary `json:"permissions_boundary,omitempty"`
}

// AWSIAMManagedPolicy preserves managed-policy metadata and all returned versions.
type AWSIAMManagedPolicy struct {
	PolicyID                      string                `json:"policy_id,omitempty"`
	PolicyName                    string                `json:"policy_name,omitempty"`
	ARN                           string                `json:"arn,omitempty"`
	Path                          string                `json:"path,omitempty"`
	Description                   string                `json:"description,omitempty"`
	DefaultVersionID              string                `json:"default_version_id,omitempty"`
	AttachmentCount               *int32                `json:"attachment_count,omitempty"`
	PermissionsBoundaryUsageCount *int32                `json:"permissions_boundary_usage_count,omitempty"`
	IsAttachable                  bool                  `json:"is_attachable"`
	CreateDate                    *time.Time            `json:"create_date,omitempty"`
	UpdateDate                    *time.Time            `json:"update_date,omitempty"`
	Versions                      []AWSIAMPolicyVersion `json:"versions,omitempty"`
}

// AWSIAMPolicyVersion retains the version identifier and decoded policy evidence.
type AWSIAMPolicyVersion struct {
	VersionID        string               `json:"version_id,omitempty"`
	IsDefaultVersion bool                 `json:"is_default_version"`
	CreateDate       *time.Time           `json:"create_date,omitempty"`
	Document         AWSIAMPolicyDocument `json:"document"`
}

// AWSIAMPolicyDocument retains the source document and its RFC3986-decoded form.
type AWSIAMPolicyDocument struct {
	RawDocument string `json:"raw_document,omitempty"`
	Document    string `json:"document,omitempty"`
	DecodeError string `json:"decode_error,omitempty"`
}

// AWSIAMInlinePolicy is an inline policy attached to an identity.
type AWSIAMInlinePolicy struct {
	Name     string               `json:"name,omitempty"`
	Document AWSIAMPolicyDocument `json:"document"`
}

// AWSIAMAttachedPolicy records an attached managed policy reference.
type AWSIAMAttachedPolicy struct {
	ARN  string `json:"arn,omitempty"`
	Name string `json:"name,omitempty"`
}

// AWSIAMPermissionsBoundary records the permissions boundary reference.
type AWSIAMPermissionsBoundary struct {
	ARN  string `json:"arn,omitempty"`
	Type string `json:"type,omitempty"`
}

// NewAWSIAMCollector creates a collector using the AWS default credential chain.
func NewAWSIAMCollector(ctx context.Context, region string) (*AWSIAMCollector, error) {
	region = strings.TrimSpace(region)
	if region == "" {
		return nil, fmt.Errorf("AWS region is required for IAM assessment")
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration for IAM: %w", err)
	}

	return &AWSIAMCollector{
		Client:    iam.NewFromConfig(cfg),
		STSClient: sts.NewFromConfig(cfg),
		PageSize:  1000,
	}, nil
}

// Assess collects authorization details and account summary independently.
// API failures are recorded in their respective coverage records.
func (c *AWSIAMCollector) Assess(
	ctx context.Context,
	accountID string,
) (*AWSIAMAssessment, error) {
	started := time.Now().UTC()
	accountID = strings.TrimSpace(accountID)

	result := &AWSIAMAssessment{
		Provider:        ProviderAWS,
		AccountID:       accountID,
		Status:          CoverageError,
		Users:           []AWSIAMUser{},
		Groups:          []AWSIAMGroup{},
		Roles:           []AWSIAMRole{},
		ManagedPolicies: []AWSIAMManagedPolicy{},
	}

	failValidation := func(err error) (*AWSIAMAssessment, error) {
		status := classifyAWSError(err)
		result.Status = status
		result.IdentityCoverage = makeAWSIAMCoverage(
			"iam_account_identity", status, 0, err, started,
		)
		result.AuthorizationCoverage = makeAWSIAMCoverage(
			"iam_authorization_details", status, 0, err, started,
		)
		result.SummaryCoverage = makeAWSIAMCoverage(
			"iam_account_summary", status, 0, err, started,
		)
		result.CredentialReportCoverage = makeAWSIAMCoverage(
			"iam_credential_report", status, 0, err, started,
		)
		result.PasswordPolicyCoverage = makeAWSIAMCoverage(
			"iam_password_policy", status, 0, err, started,
		)
		return result, err
	}

	if c == nil {
		return failValidation(fmt.Errorf("AWS IAM collector is nil"))
	}
	if c.Client == nil {
		return failValidation(fmt.Errorf("AWS IAM client is nil"))
	}
	if accountID == "" {
		return failValidation(fmt.Errorf("AWS account ID is required"))
	}
	if c.STSClient == nil {
		return failValidation(fmt.Errorf("AWS STS client is nil"))
	}

	identityStarted := time.Now().UTC()
	identity, identityErr := c.STSClient.GetCallerIdentity(
		ctx,
		&sts.GetCallerIdentityInput{},
	)
	verifiedAccountID := ""
	if identityErr == nil && identity != nil && identity.Account != nil {
		verifiedAccountID = strings.TrimSpace(*identity.Account)
	}
	if identityErr == nil && verifiedAccountID == "" {
		identityErr = fmt.Errorf("AWS STS identity response did not include an account ID")
	}
	if identityErr == nil && verifiedAccountID != accountID {
		identityErr = fmt.Errorf(
			"AWS account identity mismatch: requested %s but credentials belong to %s",
			accountID,
			verifiedAccountID,
		)
	}

	identityStatus := CoverageCompleted
	identityCount := int64(1)
	if identityErr != nil {
		identityStatus = classifyAWSError(identityErr)
		if errors.Is(identityErr, context.Canceled) ||
			errors.Is(identityErr, context.DeadlineExceeded) {
			identityStatus = CoveragePartial
		}
		identityCount = 0
	}
	result.IdentityCoverage = makeAWSIAMCoverage(
		"iam_account_identity",
		identityStatus,
		identityCount,
		identityErr,
		identityStarted,
	)
	if identityErr != nil {
		result.Status = identityStatus
		result.AuthorizationCoverage = makeAWSIAMCoverage(
			"iam_authorization_details", identityStatus, 0, identityErr, identityStarted,
		)
		result.SummaryCoverage = makeAWSIAMCoverage(
			"iam_account_summary", identityStatus, 0, identityErr, identityStarted,
		)
		result.CredentialReportCoverage = makeAWSIAMCoverage(
			"iam_credential_report", identityStatus, 0, identityErr, identityStarted,
		)
		result.PasswordPolicyCoverage = makeAWSIAMCoverage(
			"iam_password_policy", identityStatus, 0, identityErr, identityStarted,
		)
		return result, identityErr
	}

	authStarted := time.Now().UTC()
	authErr, authPages := c.collectAuthorizationDetails(ctx, result)
	authStatus := CoverageCompleted
	if authErr != nil {
		if authPages || errors.Is(authErr, context.Canceled) ||
			errors.Is(authErr, context.DeadlineExceeded) {
			authStatus = CoveragePartial
		} else {
			authStatus = classifyAWSError(authErr)
		}
	}
	if authErr == nil &&
		len(result.Users)+len(result.Groups)+len(result.Roles)+len(result.ManagedPolicies) == 0 {
		authStatus = CoverageNoData
	}
	result.AuthorizationCoverage = makeAWSIAMCoverage(
		"iam_authorization_details",
		authStatus,
		int64(len(result.Users)+len(result.Groups)+len(result.Roles)+len(result.ManagedPolicies)),
		authErr,
		authStarted,
	)

	summaryStarted := time.Now().UTC()
	summary, summaryErr := c.Client.GetAccountSummary(
		ctx,
		&iam.GetAccountSummaryInput{},
	)
	summaryStatus := CoverageCompleted
	if summaryErr != nil {
		if errors.Is(summaryErr, context.Canceled) ||
			errors.Is(summaryErr, context.DeadlineExceeded) {
			summaryStatus = CoveragePartial
		} else {
			summaryStatus = classifyAWSError(summaryErr)
		}
	} else if summary == nil {
		summaryErr = fmt.Errorf("IAM GetAccountSummary returned a nil response")
		summaryStatus = CoverageError
	} else if summary.SummaryMap == nil {
		summaryErr = fmt.Errorf("IAM GetAccountSummary returned no summary map")
		summaryStatus = CoveragePartial
	} else {
		result.AccountSummary = make(map[string]int32, len(summary.SummaryMap))
		for key, value := range summary.SummaryMap {
			result.AccountSummary[key] = value
		}
		result.AccountSummaryAvailable = true
		if len(result.AccountSummary) == 0 {
			summaryStatus = CoverageNoData
		}
	}
	result.SummaryCoverage = makeAWSIAMCoverage(
		"iam_account_summary",
		summaryStatus,
		int64(len(result.AccountSummary)),
		summaryErr,
		summaryStarted,
	)

	credentialStarted := time.Now().UTC()
	credentialReport, credentialErr := c.collectCredentialReport(ctx)
	credentialStatus := CoverageCompleted
	if credentialErr != nil {
		if errors.Is(credentialErr, context.Canceled) ||
			errors.Is(credentialErr, context.DeadlineExceeded) {
			credentialStatus = CoveragePartial
		} else {
			credentialStatus = classifyAWSError(credentialErr)
		}
	} else {
		result.CredentialReport = credentialReport
		if credentialReport != nil {
			result.CredentialReport.Freshness = assessAWSIAMEvidenceFreshness(
				credentialReport.GeneratedAt,
				time.Now().UTC(),
				awsIAMCredentialReportMaxAge,
			)
		}
		if credentialReport == nil || len(credentialReport.Users) == 0 {
			credentialStatus = CoverageNoData
		}
	}
	credentialCount := int64(0)
	if result.CredentialReport != nil {
		credentialCount = int64(len(result.CredentialReport.Users))
	}
	result.CredentialReportCoverage = makeAWSIAMCoverage(
		"iam_credential_report",
		credentialStatus,
		credentialCount,
		credentialErr,
		credentialStarted,
	)

	passwordStarted := time.Now().UTC()
	passwordPolicy, passwordErr := c.collectPasswordPolicy(ctx)
	passwordStatus := CoverageCompleted
	if passwordErr != nil {
		if errors.Is(passwordErr, context.Canceled) ||
			errors.Is(passwordErr, context.DeadlineExceeded) {
			passwordStatus = CoveragePartial
		} else {
			passwordStatus = classifyAWSError(passwordErr)
		}
	} else if passwordPolicy == nil {
		passwordErr = fmt.Errorf("IAM password policy collector returned no result")
		passwordStatus = CoverageError
	} else {
		result.PasswordPolicy = passwordPolicy
		if !passwordPolicy.Present {
			passwordStatus = CoverageNotConfigured
			passwordErr = fmt.Errorf("No account-level IAM password policy is configured; AWS does not return a custom password policy for this account")
		}
	}
	passwordCount := int64(0)
	if result.PasswordPolicy != nil && result.PasswordPolicy.Present {
		passwordCount = 1
	}
	result.PasswordPolicyCoverage = makeAWSIAMCoverage(
		"iam_password_policy",
		passwordStatus,
		passwordCount,
		passwordErr,
		passwordStarted,
	)

	authSuccessful := authStatus == CoverageCompleted || authStatus == CoverageNoData
	summarySuccessful := summaryStatus == CoverageCompleted || summaryStatus == CoverageNoData
	credentialSuccessful := credentialStatus == CoverageCompleted || credentialStatus == CoverageNoData
	passwordAbsent := passwordStatus == CoverageNotConfigured &&
		result.PasswordPolicy != nil && !result.PasswordPolicy.Present
	passwordSuccessful := passwordStatus == CoverageCompleted || passwordAbsent

	switch {
	case authSuccessful && summarySuccessful && credentialSuccessful && passwordSuccessful:
		if authStatus == CoverageNoData && summaryStatus == CoverageNoData &&
			credentialStatus == CoverageNoData && passwordAbsent {
			result.Status = CoverageNoData
		} else {
			result.Status = CoverageCompleted
		}
	case authStatus == CoveragePermissionDenied &&
		summaryStatus == CoveragePermissionDenied &&
		credentialStatus == CoveragePermissionDenied &&
		passwordStatus == CoveragePermissionDenied:
		result.Status = CoveragePermissionDenied
	case authStatus == CoverageError && summaryStatus == CoverageError &&
		credentialStatus == CoverageError && passwordStatus == CoverageError:
		result.Status = CoverageError
	default:
		result.Status = CoveragePartial
	}

	return result, nil
}

func (c *AWSIAMCollector) collectAuthorizationDetails(
	ctx context.Context,
	result *AWSIAMAssessment,
) (error, bool) {
	pageSize := c.PageSize
	if pageSize <= 0 || pageSize > 1000 {
		pageSize = 1000
	}

	var marker *string
	seenMarkers := map[string]struct{}{}
	pagesCollected := false

	for {
		output, err := c.Client.GetAccountAuthorizationDetails(
			ctx,
			&iam.GetAccountAuthorizationDetailsInput{
				MaxItems: aws.Int32(pageSize),
				Marker:   marker,
			},
		)
		if err != nil {
			return err, pagesCollected
		}
		if output == nil {
			return fmt.Errorf("IAM GetAccountAuthorizationDetails returned a nil response"), pagesCollected
		}
		pagesCollected = true

		for _, item := range output.UserDetailList {
			result.Users = append(result.Users, normalizeAWSIAMUser(item))
		}
		for _, item := range output.GroupDetailList {
			result.Groups = append(result.Groups, normalizeAWSIAMGroup(item))
		}
		for _, item := range output.RoleDetailList {
			result.Roles = append(result.Roles, normalizeAWSIAMRole(item))
		}
		for _, item := range output.Policies {
			result.ManagedPolicies = append(result.ManagedPolicies, normalizeAWSIAMManagedPolicy(item))
		}

		if !output.IsTruncated {
			return nil, pagesCollected
		}
		next := strings.TrimSpace(aws.ToString(output.Marker))
		if next == "" {
			return fmt.Errorf("IAM authorization details response is truncated but has no marker"), pagesCollected
		}
		if _, exists := seenMarkers[next]; exists {
			return fmt.Errorf("IAM authorization details returned a repeated pagination marker"), pagesCollected
		}
		seenMarkers[next] = struct{}{}
		marker = aws.String(next)
	}
}

func normalizeAWSIAMUser(item iamtypes.UserDetail) AWSIAMUser {
	result := AWSIAMUser{
		UserID:     aws.ToString(item.UserId),
		UserName:   aws.ToString(item.UserName),
		ARN:        aws.ToString(item.Arn),
		Path:       aws.ToString(item.Path),
		CreateDate: item.CreateDate,
	}
	for _, group := range item.GroupList {
		result.Groups = append(result.Groups, group)
	}
	for _, policy := range item.AttachedManagedPolicies {
		result.AttachedPolicies = append(result.AttachedPolicies, AWSIAMAttachedPolicy{
			ARN: aws.ToString(policy.PolicyArn), Name: aws.ToString(policy.PolicyName),
		})
	}
	for _, policy := range item.UserPolicyList {
		result.InlinePolicies = append(result.InlinePolicies, AWSIAMInlinePolicy{
			Name:     aws.ToString(policy.PolicyName),
			Document: normalizeAWSIAMPolicyDocument(aws.ToString(policy.PolicyDocument)),
		})
	}
	if item.PermissionsBoundary != nil {
		result.PermissionsBoundary = &AWSIAMPermissionsBoundary{
			ARN:  aws.ToString(item.PermissionsBoundary.PermissionsBoundaryArn),
			Type: string(item.PermissionsBoundary.PermissionsBoundaryType),
		}
	}
	return result
}

func normalizeAWSIAMGroup(item iamtypes.GroupDetail) AWSIAMGroup {
	result := AWSIAMGroup{
		GroupID: aws.ToString(item.GroupId), GroupName: aws.ToString(item.GroupName),
		ARN: aws.ToString(item.Arn), Path: aws.ToString(item.Path), CreateDate: item.CreateDate,
	}
	for _, policy := range item.AttachedManagedPolicies {
		result.AttachedPolicies = append(result.AttachedPolicies, AWSIAMAttachedPolicy{
			ARN: aws.ToString(policy.PolicyArn), Name: aws.ToString(policy.PolicyName),
		})
	}
	for _, policy := range item.GroupPolicyList {
		result.InlinePolicies = append(result.InlinePolicies, AWSIAMInlinePolicy{
			Name:     aws.ToString(policy.PolicyName),
			Document: normalizeAWSIAMPolicyDocument(aws.ToString(policy.PolicyDocument)),
		})
	}
	return result
}

func normalizeAWSIAMRole(item iamtypes.RoleDetail) AWSIAMRole {
	result := AWSIAMRole{
		RoleID: aws.ToString(item.RoleId), RoleName: aws.ToString(item.RoleName),
		ARN: aws.ToString(item.Arn), Path: aws.ToString(item.Path),
		CreateDate:  item.CreateDate,
		TrustPolicy: normalizeAWSIAMPolicyDocument(aws.ToString(item.AssumeRolePolicyDocument)),
	}
	if item.RoleLastUsed != nil {
		result.LastUsedDate = item.RoleLastUsed.LastUsedDate
		result.LastUsedRegion = aws.ToString(item.RoleLastUsed.Region)
	}
	for _, policy := range item.AttachedManagedPolicies {
		result.AttachedPolicies = append(result.AttachedPolicies, AWSIAMAttachedPolicy{
			ARN: aws.ToString(policy.PolicyArn), Name: aws.ToString(policy.PolicyName),
		})
	}
	for _, policy := range item.RolePolicyList {
		result.InlinePolicies = append(result.InlinePolicies, AWSIAMInlinePolicy{
			Name:     aws.ToString(policy.PolicyName),
			Document: normalizeAWSIAMPolicyDocument(aws.ToString(policy.PolicyDocument)),
		})
	}
	if item.PermissionsBoundary != nil {
		result.PermissionsBoundary = &AWSIAMPermissionsBoundary{
			ARN:  aws.ToString(item.PermissionsBoundary.PermissionsBoundaryArn),
			Type: string(item.PermissionsBoundary.PermissionsBoundaryType),
		}
	}
	return result
}

func normalizeAWSIAMManagedPolicy(item iamtypes.ManagedPolicyDetail) AWSIAMManagedPolicy {
	result := AWSIAMManagedPolicy{
		PolicyID: aws.ToString(item.PolicyId), PolicyName: aws.ToString(item.PolicyName),
		ARN: aws.ToString(item.Arn), Path: aws.ToString(item.Path),
		Description: aws.ToString(item.Description), DefaultVersionID: aws.ToString(item.DefaultVersionId),
		AttachmentCount:               item.AttachmentCount,
		PermissionsBoundaryUsageCount: item.PermissionsBoundaryUsageCount,
		IsAttachable:                  item.IsAttachable, CreateDate: item.CreateDate, UpdateDate: item.UpdateDate,
	}
	for _, version := range item.PolicyVersionList {
		result.Versions = append(result.Versions, AWSIAMPolicyVersion{
			VersionID:        aws.ToString(version.VersionId),
			IsDefaultVersion: version.IsDefaultVersion,
			CreateDate:       version.CreateDate,
			Document:         normalizeAWSIAMPolicyDocument(aws.ToString(version.Document)),
		})
	}
	return result
}

func normalizeAWSIAMPolicyDocument(raw string) AWSIAMPolicyDocument {
	result := AWSIAMPolicyDocument{RawDocument: raw}
	if raw == "" {
		return result
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		result.DecodeError = err.Error()
		return result
	}
	result.Document = decoded
	return result
}

func makeAWSIAMCoverage(
	category string,
	status CoverageStatus,
	count int64,
	err error,
	started time.Time,
) Coverage {
	completed := time.Now().UTC()
	result := Coverage{
		Provider: ProviderAWS, Category: category, Status: status,
		ResourceCount: count, StartedAt: started, CompletedAt: completed,
		DurationMs: completed.Sub(started).Milliseconds(),
	}
	if err != nil {
		result.Message = err.Error()
	}
	return result
}
