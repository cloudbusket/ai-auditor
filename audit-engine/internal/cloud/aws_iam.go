package cloud

import (
	"context"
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
}

// AWSIAMCollector retrieves account-wide IAM authorization evidence.
type AWSIAMCollector struct {
	Client    AWSIAMAPI
	STSClient AWSSTSAPI
	PageSize  int32
}

// AWSIAMAssessment keeps authorization details and account summary independent.
type AWSIAMAssessment struct {
	Provider                Provider              `json:"provider"`
	AccountID               string                `json:"account_id"`
	Status                  CoverageStatus        `json:"status"`
	IdentityCoverage        Coverage              `json:"identity_coverage"`
	Users                   []AWSIAMUser          `json:"users"`
	Groups                  []AWSIAMGroup         `json:"groups"`
	Roles                   []AWSIAMRole          `json:"roles"`
	ManagedPolicies         []AWSIAMManagedPolicy `json:"managed_policies"`
	AccountSummary          map[string]int32      `json:"account_summary,omitempty"`
	AccountSummaryAvailable bool                  `json:"account_summary_available"`
	AuthorizationCoverage   Coverage              `json:"authorization_coverage"`
	SummaryCoverage         Coverage              `json:"summary_coverage"`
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

	authSuccessful := authStatus == CoverageCompleted || authStatus == CoverageNoData
	summarySuccessful := summaryStatus == CoverageCompleted || summaryStatus == CoverageNoData

	switch {
	case authStatus == CoverageNoData && summaryStatus == CoverageNoData:
		result.Status = CoverageNoData
	case authSuccessful && summarySuccessful:
		result.Status = CoverageCompleted
	case authStatus == CoveragePermissionDenied && summaryStatus == CoveragePermissionDenied:
		result.Status = CoveragePermissionDenied
	case authStatus == CoverageError && summaryStatus == CoverageError:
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
