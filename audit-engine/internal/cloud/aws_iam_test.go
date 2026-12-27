package cloud

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

type mockAWSIAM struct {
	authOutputs               []*iam.GetAccountAuthorizationDetailsOutput
	authErrors                map[int]error
	summary                   *iam.GetAccountSummaryOutput
	summaryErr                error
	authInputs                []*iam.GetAccountAuthorizationDetailsInput
	summaryCalls              int
	credentialGenerateOutputs []*iam.GenerateCredentialReportOutput
	credentialGenerate        *iam.GenerateCredentialReportOutput
	credentialGenerateErr     error
	credentialGenerateCalls   int
	credentialReport          *iam.GetCredentialReportOutput
	credentialReportErr       error
	credentialReportCalls     int
	passwordPolicy            *iam.GetAccountPasswordPolicyOutput
	passwordPolicyErr         error
	passwordPolicyCalls       int
}

func (m *mockAWSIAM) GetAccountAuthorizationDetails(
	_ context.Context,
	input *iam.GetAccountAuthorizationDetailsInput,
	_ ...func(*iam.Options),
) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	m.authInputs = append(m.authInputs, input)
	index := len(m.authInputs) - 1
	if err := m.authErrors[index]; err != nil {
		return nil, err
	}
	if index >= len(m.authOutputs) {
		return nil, errors.New("unexpected authorization request")
	}
	return m.authOutputs[index], nil
}

func (m *mockAWSIAM) GetAccountSummary(
	_ context.Context,
	_ *iam.GetAccountSummaryInput,
	_ ...func(*iam.Options),
) (*iam.GetAccountSummaryOutput, error) {
	m.summaryCalls++
	return m.summary, m.summaryErr
}

func (m *mockAWSIAM) GenerateCredentialReport(
	_ context.Context,
	_ *iam.GenerateCredentialReportInput,
	_ ...func(*iam.Options),
) (*iam.GenerateCredentialReportOutput, error) {
	m.credentialGenerateCalls++
	if m.credentialGenerateErr != nil {
		return nil, m.credentialGenerateErr
	}
	if len(m.credentialGenerateOutputs) > 0 {
		index := m.credentialGenerateCalls - 1
		if index >= len(m.credentialGenerateOutputs) {
			index = len(m.credentialGenerateOutputs) - 1
		}
		return m.credentialGenerateOutputs[index], nil
	}
	return m.credentialGenerate, nil
}

func (m *mockAWSIAM) GetCredentialReport(
	_ context.Context,
	_ *iam.GetCredentialReportInput,
	_ ...func(*iam.Options),
) (*iam.GetCredentialReportOutput, error) {
	m.credentialReportCalls++
	if len(m.credentialGenerateOutputs) > 0 &&
		m.credentialGenerateCalls < len(m.credentialGenerateOutputs) {
		return nil, errors.New("credential report retrieved before generation completed")
	}
	return m.credentialReport, m.credentialReportErr
}

func (m *mockAWSIAM) GetAccountPasswordPolicy(
	_ context.Context,
	_ *iam.GetAccountPasswordPolicyInput,
	_ ...func(*iam.Options),
) (*iam.GetAccountPasswordPolicyOutput, error) {
	m.passwordPolicyCalls++
	return m.passwordPolicy, m.passwordPolicyErr
}

type mockAWSIAMSTS struct {
	output *sts.GetCallerIdentityOutput
	err    error
	calls  int
}

func (m *mockAWSIAMSTS) GetCallerIdentity(
	_ context.Context,
	_ *sts.GetCallerIdentityInput,
	_ ...func(*sts.Options),
) (*sts.GetCallerIdentityOutput, error) {
	m.calls++
	return m.output, m.err
}

func newAWSIAMTestCollector(client *mockAWSIAM, accountID string) *AWSIAMCollector {
	if client.credentialGenerate == nil && client.credentialGenerateErr == nil {
		client.credentialGenerate = &iam.GenerateCredentialReportOutput{
			State: iamtypes.ReportStateTypeComplete,
		}
	}
	if client.credentialReport == nil && client.credentialReportErr == nil {
		header := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_2_active"
		root := "<root_account>,arn:aws:iam::" + accountID + ":root,N/A,false,N/A,N/A,N/A,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,false"
		generatedAt := time.Now().UTC()
		client.credentialReport = &iam.GetCredentialReportOutput{
			Content:       []byte(header + "\n" + root + "\n"),
			GeneratedTime: &generatedAt,
		}
	}
	if client.passwordPolicy == nil && client.passwordPolicyErr == nil {
		client.passwordPolicy = &iam.GetAccountPasswordPolicyOutput{
			PasswordPolicy: &iamtypes.PasswordPolicy{},
		}
	}

	return &AWSIAMCollector{
		Client: client,
		STSClient: &mockAWSIAMSTS{
			output: &sts.GetCallerIdentityOutput{Account: aws.String(accountID)},
		},
		PageSize: 25,
	}
}

func iamAccessDenied() error {
	return &smithy.GenericAPIError{
		Code:    "AccessDenied",
		Message: "access denied",
	}
}

func TestAWSIAMAssessRejectsAccountIdentityMismatch(t *testing.T) {
	mock := &mockAWSIAM{
		summary: &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"Users": 1}},
	}
	stsMock := &mockAWSIAMSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("999988887777")},
	}
	collector := &AWSIAMCollector{Client: mock, STSClient: stsMock}

	result, err := collector.Assess(context.Background(), "123456789012")
	if err == nil || !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("expected account identity mismatch, got %v", err)
	}
	if stsMock.calls != 1 || len(mock.authInputs) != 0 || mock.summaryCalls != 0 ||
		mock.credentialGenerateCalls != 0 || mock.credentialReportCalls != 0 ||
		mock.passwordPolicyCalls != 0 {
		t.Fatalf("IAM APIs called despite identity mismatch: STS=%d authorization=%d summary=%d credential_generate=%d credential_report=%d password_policy=%d",
			stsMock.calls, len(mock.authInputs), mock.summaryCalls,
			mock.credentialGenerateCalls, mock.credentialReportCalls, mock.passwordPolicyCalls)
	}
	if result.IdentityCoverage.Status != CoverageError ||
		result.AuthorizationCoverage.Status != CoverageError ||
		result.SummaryCoverage.Status != CoverageError ||
		result.CredentialReportCoverage.Status != CoverageError ||
		result.PasswordPolicyCoverage.Status != CoverageError {
		t.Fatal("all coverage records should report account identity mismatch")
	}
}

func TestAWSIAMAssessStopsWhenSTSIdentityCannotBeVerified(t *testing.T) {
	tests := []struct {
		name   string
		output *sts.GetCallerIdentityOutput
		err    error
		want   CoverageStatus
	}{
		{name: "STS access denied", err: iamAccessDenied(), want: CoveragePermissionDenied},
		{name: "nil response", want: CoverageError},
		{name: "missing account", output: &sts.GetCallerIdentityOutput{}, want: CoverageError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockAWSIAM{}
			stsMock := &mockAWSIAMSTS{output: tt.output, err: tt.err}
			collector := &AWSIAMCollector{Client: mock, STSClient: stsMock}

			result, err := collector.Assess(context.Background(), "123456789012")
			if err == nil {
				t.Fatal("expected STS identity verification error")
			}
			if stsMock.calls != 1 || len(mock.authInputs) != 0 || mock.summaryCalls != 0 ||
				mock.credentialGenerateCalls != 0 || mock.credentialReportCalls != 0 ||
				mock.passwordPolicyCalls != 0 {
				t.Fatalf("IAM APIs called despite failed STS verification: STS=%d authorization=%d summary=%d credential_generate=%d credential_report=%d password_policy=%d",
					stsMock.calls, len(mock.authInputs), mock.summaryCalls,
					mock.credentialGenerateCalls, mock.credentialReportCalls, mock.passwordPolicyCalls)
			}
			coverage := []CoverageStatus{
				result.IdentityCoverage.Status,
				result.AuthorizationCoverage.Status,
				result.SummaryCoverage.Status,
				result.CredentialReportCoverage.Status,
				result.PasswordPolicyCoverage.Status,
			}
			for _, status := range coverage {
				if status != tt.want {
					t.Fatalf("coverage status = %s, want %s", status, tt.want)
				}
			}
		})
	}
}

func TestAWSIAMAssessPaginatesUsingTruncationMarker(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
			{
				UserDetailList: []iamtypes.UserDetail{
					{UserName: aws.String("first-user")},
				},
				IsTruncated: true,
				Marker:      aws.String("page-2"),
			},
			{
				RoleDetailList: []iamtypes.RoleDetail{
					{RoleName: aws.String("second-role")},
				},
			},
		},
		summary: &iam.GetAccountSummaryOutput{
			SummaryMap: map[string]int32{"Users": 1},
		},
	}
	collector := newAWSIAMTestCollector(mock, "111122223333")

	result, err := collector.Assess(context.Background(), "  111122223333  ")
	if err != nil {
		t.Fatal(err)
	}
	if result.AccountID != "111122223333" {
		t.Fatalf("account ID = %q", result.AccountID)
	}
	if len(result.Users) != 1 || len(result.Roles) != 1 {
		t.Fatalf("expected records from both pages; users=%d roles=%d",
			len(result.Users), len(result.Roles))
	}
	if len(mock.authInputs) != 2 {
		t.Fatalf("authorization calls = %d, want 2", len(mock.authInputs))
	}
	if aws.ToInt32(mock.authInputs[0].MaxItems) != 25 {
		t.Fatalf("first page size = %d", aws.ToInt32(mock.authInputs[0].MaxItems))
	}
	if aws.ToString(mock.authInputs[1].Marker) != "page-2" {
		t.Fatalf("second marker = %q", aws.ToString(mock.authInputs[1].Marker))
	}
	if result.Status != CoverageCompleted {
		t.Fatalf("overall status = %q, want completed", result.Status)
	}
}

func TestAWSIAMAssessRejectsTruncatedResponseWithoutMarker(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
			{
				UserDetailList: []iamtypes.UserDetail{
					{UserName: aws.String("preserved-user")},
				},
				IsTruncated: true,
			},
		},
		summary: &iam.GetAccountSummaryOutput{
			SummaryMap: map[string]int32{"Users": 1},
		},
	}
	result, err := (newAWSIAMTestCollector(mock, "111122223333")).Assess(
		context.Background(), "111122223333",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Users) != 1 {
		t.Fatalf("expected first-page user to be preserved, got %d", len(result.Users))
	}
	if result.AuthorizationCoverage.Status != CoveragePartial {
		t.Fatalf("authorization status = %q", result.AuthorizationCoverage.Status)
	}
	if !strings.Contains(result.AuthorizationCoverage.Message, "no marker") {
		t.Fatalf("unexpected coverage message: %q", result.AuthorizationCoverage.Message)
	}
	if result.Status != CoveragePartial {
		t.Fatalf("overall status = %q, want partial", result.Status)
	}
}

func TestAWSIAMAssessRejectsRepeatedMarker(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
			{IsTruncated: true, Marker: aws.String("repeat")},
			{IsTruncated: true, Marker: aws.String("repeat")},
		},
		summary: &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{}},
	}
	result, err := (newAWSIAMTestCollector(mock, "111122223333")).Assess(
		context.Background(), "111122223333",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(mock.authInputs) != 2 {
		t.Fatalf("authorization calls = %d, want 2", len(mock.authInputs))
	}
	if result.AuthorizationCoverage.Status != CoveragePartial {
		t.Fatalf("authorization status = %q", result.AuthorizationCoverage.Status)
	}
	if !strings.Contains(result.AuthorizationCoverage.Message, "repeated") {
		t.Fatalf("unexpected message: %q", result.AuthorizationCoverage.Message)
	}
}

func TestAWSIAMAssessPreservesPartialPageOnAccessDenied(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
			{
				UserDetailList: []iamtypes.UserDetail{
					{UserName: aws.String("visible-user")},
				},
				IsTruncated: true,
				Marker:      aws.String("next"),
			},
		},
		authErrors: map[int]error{1: iamAccessDenied()},
		summary: &iam.GetAccountSummaryOutput{
			SummaryMap: map[string]int32{"Users": 1},
		},
	}
	result, err := (newAWSIAMTestCollector(mock, "111122223333")).Assess(
		context.Background(), "111122223333",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Users) != 1 {
		t.Fatalf("partial user evidence lost: got %d users", len(result.Users))
	}
	if result.AuthorizationCoverage.Status != CoveragePartial {
		t.Fatalf("authorization status = %q", result.AuthorizationCoverage.Status)
	}
	if result.SummaryCoverage.Status != CoverageCompleted {
		t.Fatalf("summary status = %q", result.SummaryCoverage.Status)
	}
	if result.Status != CoveragePartial {
		t.Fatalf("overall status = %q", result.Status)
	}
}

func TestAWSIAMAssessKeepsSummaryIndependentOnAccessDenied(t *testing.T) {
	mock := &mockAWSIAM{
		authErrors: map[int]error{0: iamAccessDenied()},
		summary: &iam.GetAccountSummaryOutput{
			SummaryMap: map[string]int32{"Users": 3},
		},
	}
	result, err := (newAWSIAMTestCollector(mock, "111122223333")).Assess(
		context.Background(), "111122223333",
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.AuthorizationCoverage.Status != CoveragePermissionDenied {
		t.Fatalf("authorization status = %q", result.AuthorizationCoverage.Status)
	}
	if result.SummaryCoverage.Status != CoverageCompleted {
		t.Fatalf("summary status = %q", result.SummaryCoverage.Status)
	}
	if !result.AccountSummaryAvailable || result.AccountSummary["Users"] != 3 {
		t.Fatalf("summary evidence not retained: %#v", result.AccountSummary)
	}
	if result.Status != CoveragePartial {
		t.Fatalf("overall status = %q, want partial", result.Status)
	}
}

func TestAWSIAMAssessBothEmptyReturnsNoData(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{{}},
		summary:     &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{}},
	}
	result, err := (newAWSIAMTestCollector(mock, "111122223333")).Assess(
		context.Background(), "111122223333",
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.AuthorizationCoverage.Status != CoverageNoData ||
		result.SummaryCoverage.Status != CoverageNoData ||
		result.CredentialReportCoverage.Status != CoverageCompleted ||
		result.PasswordPolicyCoverage.Status != CoverageCompleted ||
		result.Status != CoverageCompleted {
		t.Fatalf("unexpected statuses: overall=%q auth=%q summary=%q credential=%q password_policy=%q",
			result.Status, result.AuthorizationCoverage.Status, result.SummaryCoverage.Status,
			result.CredentialReportCoverage.Status, result.PasswordPolicyCoverage.Status)
	}
	if !result.AccountSummaryAvailable {
		t.Fatal("an explicitly returned empty summary map should be available")
	}
}

func TestAWSIAMAssessCredentialAndPasswordPolicyCoverageFailures(t *testing.T) {
	tests := []struct {
		name             string
		credentialGenErr error
		credentialGetErr error
		passwordErr      error
		wantCredential   CoverageStatus
		wantPassword     CoverageStatus
		wantOverall      CoverageStatus
		wantReportCalls  int
	}{
		{
			name:             "credential report generation denied",
			credentialGenErr: iamAccessDenied(),
			wantCredential:   CoveragePermissionDenied,
			wantPassword:     CoverageCompleted,
			wantOverall:      CoveragePartial,
		},
		{
			name:             "credential report retrieval denied",
			credentialGetErr: iamAccessDenied(),
			wantCredential:   CoveragePermissionDenied,
			wantPassword:     CoverageCompleted,
			wantOverall:      CoveragePartial,
			wantReportCalls:  1,
		},
		{
			name:            "password policy access denied",
			passwordErr:     iamAccessDenied(),
			wantCredential:  CoverageCompleted,
			wantPassword:    CoveragePermissionDenied,
			wantOverall:     CoveragePartial,
			wantReportCalls: 1,
		},
		{
			name:             "credential report generic failure",
			credentialGenErr: errors.New("credential report service unavailable"),
			wantCredential:   CoverageError,
			wantPassword:     CoverageCompleted,
			wantOverall:      CoveragePartial,
		},
		{
			name:            "password policy not configured",
			passwordErr:     &iamtypes.NoSuchEntityException{},
			wantCredential:  CoverageCompleted,
			wantPassword:    CoverageNotConfigured,
			wantOverall:     CoverageCompleted,
			wantReportCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockAWSIAM{
				authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{{}},
				summary: &iam.GetAccountSummaryOutput{
					SummaryMap: map[string]int32{"Users": 1},
				},
				credentialGenerateErr: tt.credentialGenErr,
				credentialReportErr:   tt.credentialGetErr,
				passwordPolicyErr:     tt.passwordErr,
			}

			result, err := newAWSIAMTestCollector(mock, "123456789012").Assess(
				context.Background(), "123456789012",
			)
			if err != nil {
				t.Fatalf("Assess returned unexpected error: %v", err)
			}

			if result.AuthorizationCoverage.Status != CoverageNoData {
				t.Errorf("authorization status = %s, want %s",
					result.AuthorizationCoverage.Status, CoverageNoData)
			}
			if result.SummaryCoverage.Status != CoverageCompleted {
				t.Errorf("summary status = %s, want %s",
					result.SummaryCoverage.Status, CoverageCompleted)
			}
			if result.CredentialReportCoverage.Status != tt.wantCredential {
				t.Errorf("credential report status = %s, want %s",
					result.CredentialReportCoverage.Status, tt.wantCredential)
			}
			if result.PasswordPolicyCoverage.Status != tt.wantPassword {
				t.Errorf("password policy status = %s, want %s",
					result.PasswordPolicyCoverage.Status, tt.wantPassword)
			}
			if tt.name == "password policy not configured" {
				wantMessage := "No account-level IAM password policy is configured; AWS does not return a custom password policy for this account"
				if result.PasswordPolicyCoverage.Message != wantMessage {
					t.Errorf("password policy message = %q, want %q",
						result.PasswordPolicyCoverage.Message, wantMessage)
				}
			}
			if result.Status != tt.wantOverall {
				t.Errorf("overall status = %s, want %s",
					result.Status, tt.wantOverall)
			}

			if mock.credentialGenerateCalls != 1 {
				t.Errorf("credential generation calls = %d, want 1",
					mock.credentialGenerateCalls)
			}
			if mock.credentialReportCalls != tt.wantReportCalls {
				t.Errorf("credential report retrieval calls = %d, want %d",
					mock.credentialReportCalls, tt.wantReportCalls)
			}
			if mock.passwordPolicyCalls != 1 {
				t.Errorf("password policy calls = %d, want 1",
					mock.passwordPolicyCalls)
			}
		})
	}
}

func TestNormalizeAWSIAMPolicyDocumentPreservesRawAndPlus(t *testing.T) {
	raw := url.PathEscape(`{"Resource":"arn:aws:s3:::bucket+a"}`)
	document := normalizeAWSIAMPolicyDocument(raw)

	if document.RawDocument != raw {
		t.Fatalf("raw document changed: %q", document.RawDocument)
	}
	if document.Document != `{"Resource":"arn:aws:s3:::bucket+a"}` {
		t.Fatalf("decoded document = %q", document.Document)
	}
	if document.DecodeError != "" {
		t.Fatalf("unexpected decode error: %s", document.DecodeError)
	}
}

func TestNormalizeAWSIAMPolicyDocumentPreservesDecodeError(t *testing.T) {
	document := normalizeAWSIAMPolicyDocument("%zz")
	if document.RawDocument != "%zz" {
		t.Fatalf("raw document lost: %q", document.RawDocument)
	}
	if document.DecodeError == "" {
		t.Fatal("expected malformed escape to be reported")
	}
	if document.Document != "" {
		t.Fatalf("malformed document should not be decoded: %q", document.Document)
	}
}

func TestAWSIAMAssessValidationErrors(t *testing.T) {
	tests := []struct {
		name      string
		collector *AWSIAMCollector
		accountID string
	}{
		{name: "nil collector"},
		{name: "nil client", collector: &AWSIAMCollector{}},
		{name: "blank account", collector: &AWSIAMCollector{Client: &mockAWSIAM{}}, accountID: "  "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tt.collector.Assess(context.Background(), tt.accountID)
			if err == nil {
				t.Fatal("expected validation error")
			}
			if result == nil || result.Status != CoverageError {
				t.Fatalf("unexpected result: %#v", result)
			}
			if result.IdentityCoverage.Status != CoverageError ||
				result.AuthorizationCoverage.Status != CoverageError ||
				result.SummaryCoverage.Status != CoverageError ||
				result.CredentialReportCoverage.Status != CoverageError ||
				result.PasswordPolicyCoverage.Status != CoverageError {
				t.Fatal("all coverage records should report validation failure")
			}
		})
	}
}

func TestAWSIAMAssessHandlesNilAuthorizationResponse(t *testing.T) {
	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{nil},
		summary:     &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"Users": 1}},
	}
	result, err := (newAWSIAMTestCollector(mock, "123456789012")).Assess(context.Background(), "123456789012")
	if err != nil {
		t.Fatal(err)
	}
	if result.AuthorizationCoverage.Status != CoverageError {
		t.Fatalf("authorization status = %s, want error", result.AuthorizationCoverage.Status)
	}
	if result.SummaryCoverage.Status != CoverageCompleted || result.Status != CoveragePartial {
		t.Fatalf("unexpected independent summary/overall status: summary=%s overall=%s",
			result.SummaryCoverage.Status, result.Status)
	}
}

func TestAWSIAMAssessSummaryFailureCases(t *testing.T) {
	tests := []struct {
		name       string
		summary    *iam.GetAccountSummaryOutput
		summaryErr error
		want       CoverageStatus
	}{
		{name: "access denied", summaryErr: iamAccessDenied(), want: CoveragePermissionDenied},
		{name: "nil response", want: CoverageError},
		{name: "nil summary map", summary: &iam.GetAccountSummaryOutput{}, want: CoveragePartial},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockAWSIAM{
				authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
					{UserDetailList: []iamtypes.UserDetail{{UserName: aws.String("alice")}}},
				},
				summary:    tt.summary,
				summaryErr: tt.summaryErr,
			}
			result, err := (newAWSIAMTestCollector(mock, "123456789012")).Assess(context.Background(), "123456789012")
			if err != nil {
				t.Fatal(err)
			}
			if result.AuthorizationCoverage.Status != CoverageCompleted {
				t.Fatalf("authorization status = %s, want completed", result.AuthorizationCoverage.Status)
			}
			if result.SummaryCoverage.Status != tt.want {
				t.Fatalf("summary status = %s, want %s", result.SummaryCoverage.Status, tt.want)
			}
			if result.AccountSummaryAvailable {
				t.Fatal("summary should not be marked available")
			}
			if result.Status != CoveragePartial {
				t.Fatalf("overall status = %s, want partial", result.Status)
			}
		})
	}
}

func TestAWSIAMAssessContextErrorsArePartial(t *testing.T) {
	tests := []struct {
		name        string
		authErrors  map[int]error
		summaryErr  error
		wantAuth    CoverageStatus
		wantSummary CoverageStatus
	}{
		{
			name:        "authorization canceled",
			authErrors:  map[int]error{0: context.Canceled},
			summaryErr:  context.Canceled,
			wantAuth:    CoveragePartial,
			wantSummary: CoveragePartial,
		},
		{
			name:        "summary deadline",
			summaryErr:  context.DeadlineExceeded,
			wantAuth:    CoverageCompleted,
			wantSummary: CoveragePartial,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockAWSIAM{
				authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
					{UserDetailList: []iamtypes.UserDetail{{UserName: aws.String("alice")}}},
				},
				authErrors: tt.authErrors,
				summary:    &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"Users": 1}},
				summaryErr: tt.summaryErr,
			}
			result, err := (newAWSIAMTestCollector(mock, "123456789012")).Assess(context.Background(), "123456789012")
			if err != nil {
				t.Fatal(err)
			}
			if result.AuthorizationCoverage.Status != tt.wantAuth ||
				result.SummaryCoverage.Status != tt.wantSummary {
				t.Fatalf("unexpected coverage: authorization=%s summary=%s",
					result.AuthorizationCoverage.Status, result.SummaryCoverage.Status)
			}
			if result.Status != CoveragePartial {
				t.Fatalf("overall status = %s, want partial", result.Status)
			}
		})
	}
}

func TestAWSIAMAssessPageSizeBounds(t *testing.T) {
	for _, pageSize := range []int32{0, -5, 1001} {
		t.Run(strings.ReplaceAll(strings.TrimSpace(
			map[int32]string{0: "zero", -5: "negative", 1001: "above maximum"}[pageSize]), " ", "_"),
			func(t *testing.T) {
				mock := &mockAWSIAM{
					authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{
						{UserDetailList: []iamtypes.UserDetail{{UserName: aws.String("alice")}}},
					},
					summary: &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"Users": 1}},
				}
				_, err := (func() *AWSIAMCollector {
					c := newAWSIAMTestCollector(mock, "123456789012")
					c.PageSize = pageSize
					return c
				}()).Assess(
					context.Background(), "123456789012")
				if err != nil {
					t.Fatal(err)
				}
				if len(mock.authInputs) != 1 || aws.ToInt32(mock.authInputs[0].MaxItems) != 1000 {
					t.Fatalf("requested MaxItems = %#v, want 1000", mock.authInputs)
				}
			})
	}
}

func TestAWSIAMAssessNormalizesIdentityAndPolicyEvidence(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	used := created.Add(24 * time.Hour)
	inlineRaw := url.PathEscape(`{"Version":"2012-10-17","Statement":[]}`)
	trustRaw := url.PathEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow"}]}`)
	versionRaw := url.PathEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny"}]}`)

	mock := &mockAWSIAM{
		authOutputs: []*iam.GetAccountAuthorizationDetailsOutput{{
			UserDetailList: []iamtypes.UserDetail{{
				UserId: aws.String("user-id"), UserName: aws.String("alice"),
				Arn:  aws.String("arn:aws:iam::123456789012:user/alice"),
				Path: aws.String("/engineering/"), CreateDate: &created,
				GroupList: []string{"developers"},
				AttachedManagedPolicies: []iamtypes.AttachedPolicy{{
					PolicyArn:  aws.String("arn:aws:iam::aws:policy/ReadOnlyAccess"),
					PolicyName: aws.String("ReadOnlyAccess"),
				}},
				UserPolicyList: []iamtypes.PolicyDetail{{
					PolicyName: aws.String("inline-user"), PolicyDocument: aws.String(inlineRaw),
				}},
				PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{
					PermissionsBoundaryArn:  aws.String("arn:aws:iam::123456789012:policy/boundary"),
					PermissionsBoundaryType: iamtypes.PermissionsBoundaryAttachmentTypePolicy,
				},
			}},
			GroupDetailList: []iamtypes.GroupDetail{{
				GroupId: aws.String("group-id"), GroupName: aws.String("developers"),
				Arn: aws.String("arn:aws:iam::123456789012:group/developers"),
				AttachedManagedPolicies: []iamtypes.AttachedPolicy{{
					PolicyArn:  aws.String("arn:aws:iam::aws:policy/PowerUserAccess"),
					PolicyName: aws.String("PowerUserAccess"),
				}},
				GroupPolicyList: []iamtypes.PolicyDetail{{
					PolicyName: aws.String("inline-group"), PolicyDocument: aws.String(inlineRaw),
				}},
			}},
			RoleDetailList: []iamtypes.RoleDetail{{
				RoleId: aws.String("role-id"), RoleName: aws.String("deploy"),
				Arn:  aws.String("arn:aws:iam::123456789012:role/deploy"),
				Path: aws.String("/service/"), CreateDate: &created,
				AssumeRolePolicyDocument: aws.String(trustRaw),
				RoleLastUsed: &iamtypes.RoleLastUsed{
					LastUsedDate: &used, Region: aws.String("ap-south-1"),
				},
				AttachedManagedPolicies: []iamtypes.AttachedPolicy{{
					PolicyArn:  aws.String("arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess"),
					PolicyName: aws.String("AmazonEC2ReadOnlyAccess"),
				}},
				RolePolicyList: []iamtypes.PolicyDetail{{
					PolicyName: aws.String("inline-role"), PolicyDocument: aws.String(inlineRaw),
				}},
				PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{
					PermissionsBoundaryArn:  aws.String("arn:aws:iam::123456789012:policy/role-boundary"),
					PermissionsBoundaryType: iamtypes.PermissionsBoundaryAttachmentTypePolicy,
				},
			}},
			Policies: []iamtypes.ManagedPolicyDetail{{
				PolicyId: aws.String("policy-id"), PolicyName: aws.String("CustomPolicy"),
				Arn:  aws.String("arn:aws:iam::123456789012:policy/CustomPolicy"),
				Path: aws.String("/custom/"), Description: aws.String("test policy"),
				DefaultVersionId: aws.String("v2"), AttachmentCount: aws.Int32(2),
				PermissionsBoundaryUsageCount: aws.Int32(1), IsAttachable: true,
				CreateDate: &created, UpdateDate: &used,
				PolicyVersionList: []iamtypes.PolicyVersion{
					{VersionId: aws.String("v1"), IsDefaultVersion: false, Document: aws.String(inlineRaw)},
					{VersionId: aws.String("v2"), IsDefaultVersion: true, Document: aws.String(versionRaw)},
				},
			}},
		}},
		summary: &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"Users": 1}},
	}

	result, err := (newAWSIAMTestCollector(mock, "123456789012")).Assess(context.Background(), "123456789012")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != CoverageCompleted {
		t.Fatalf("overall status = %s, want completed", result.Status)
	}
	if len(result.Users) != 1 || len(result.Groups) != 1 ||
		len(result.Roles) != 1 || len(result.ManagedPolicies) != 1 {
		t.Fatalf("unexpected normalized counts: users=%d groups=%d roles=%d policies=%d",
			len(result.Users), len(result.Groups), len(result.Roles), len(result.ManagedPolicies))
	}

	user := result.Users[0]
	if user.UserID != "user-id" || user.UserName != "alice" ||
		len(user.Groups) != 1 || user.Groups[0] != "developers" ||
		len(user.AttachedPolicies) != 1 || len(user.InlinePolicies) != 1 {
		t.Fatalf("user evidence not normalized: %#v", user)
	}
	if user.PermissionsBoundary == nil ||
		user.PermissionsBoundary.ARN != "arn:aws:iam::123456789012:policy/boundary" ||
		user.PermissionsBoundary.Type != string(iamtypes.PermissionsBoundaryAttachmentTypePolicy) {
		t.Fatalf("user permissions boundary not preserved: %#v", user.PermissionsBoundary)
	}
	if user.InlinePolicies[0].Document.Document != `{"Version":"2012-10-17","Statement":[]}` {
		t.Fatalf("user inline policy document not decoded: %#v", user.InlinePolicies[0])
	}

	group := result.Groups[0]
	if group.GroupID != "group-id" || group.GroupName != "developers" ||
		len(group.AttachedPolicies) != 1 || len(group.InlinePolicies) != 1 {
		t.Fatalf("group evidence not normalized: %#v", group)
	}

	role := result.Roles[0]
	if role.RoleID != "role-id" || role.RoleName != "deploy" ||
		role.LastUsedDate == nil || !role.LastUsedDate.Equal(used) ||
		role.LastUsedRegion != "ap-south-1" ||
		role.TrustPolicy.Document == "" ||
		len(role.AttachedPolicies) != 1 || len(role.InlinePolicies) != 1 ||
		role.PermissionsBoundary == nil {
		t.Fatalf("role evidence not normalized: %#v", role)
	}

	policy := result.ManagedPolicies[0]
	if policy.PolicyID != "policy-id" || policy.PolicyName != "CustomPolicy" ||
		policy.DefaultVersionID != "v2" || policy.AttachmentCount == nil ||
		*policy.AttachmentCount != 2 || policy.PermissionsBoundaryUsageCount == nil ||
		*policy.PermissionsBoundaryUsageCount != 1 || len(policy.Versions) != 2 {
		t.Fatalf("managed policy metadata not normalized: %#v", policy)
	}
	if policy.Versions[0].IsDefaultVersion || !policy.Versions[1].IsDefaultVersion ||
		policy.Versions[1].Document.Document == "" {
		t.Fatalf("managed policy versions not preserved: %#v", policy.Versions)
	}
}

func TestParseAWSIAMCredentialReportPreservesRootAndSentinelValues(t *testing.T) {
	header := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_2_active"
	root := "<root_account>,arn:aws:iam::123456789012:root,N/A,true,2026-12-01T00:00:00+00:00,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,false"
	user := "alice,arn:aws:iam::123456789012:user/alice,2025-01-01T00:00:00+00:00,true,no_information,2025-01-01T00:00:00+00:00,N/A,false,true,2025-01-01T00:00:00+00:00,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,false"
	generated := time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC)

	report, err := parseAWSIAMCredentialReport([]byte(header+"\n"+root+"\n"+user+"\n"), &generated)
	if err != nil {
		t.Fatalf("parse credential report: %v", err)
	}
	if report.GeneratedAt == nil || !report.GeneratedAt.Equal(generated) {
		t.Fatalf("generated timestamp not preserved: %#v", report.GeneratedAt)
	}
	if len(report.Users) != 2 {
		t.Fatalf("expected root and IAM user rows, got %d", len(report.Users))
	}
	if report.Users[0].UserName != "<root_account>" || report.Users[0].MFAActive != "true" {
		t.Fatalf("root account row not preserved: %#v", report.Users[0])
	}
	if report.Users[1].UserName != "alice" ||
		report.Users[1].PasswordLastUsed != "no_information" ||
		report.Users[1].PasswordNextRotation != "N/A" ||
		report.Users[1].AccessKey1Active != "true" {
		t.Fatalf("IAM user evidence or sentinel values changed: %#v", report.Users[1])
	}
}

func TestParseAWSIAMCredentialReportSupportsReorderedColumns(t *testing.T) {
	header := "mfa_active,user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_2_active"
	row := "true,alice,arn:aws:iam::123456789012:user/alice,2025-01-01T00:00:00+00:00,true,N/A,N/A,N/A,true,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,false"

	report, err := parseAWSIAMCredentialReport([]byte(header+"\n"+row+"\n"), nil)
	if err != nil {
		t.Fatalf("parse reordered report: %v", err)
	}
	if len(report.Users) != 1 || report.Users[0].UserName != "alice" ||
		report.Users[0].MFAActive != "true" ||
		report.Users[0].AccessKey1Active != "true" {
		t.Fatalf("reordered columns parsed incorrectly: %#v", report.Users)
	}
}

func TestParseAWSIAMCredentialReportRejectsInvalidCSV(t *testing.T) {
	header := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_2_active"

	tests := []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"missing required column", "user,arn\nalice,arn"},
		{"duplicate column", header + ",user\n"},
		{"wrong row width", header + "\nalice,arn\n"},
		{"empty username", header + "\n,arn,,,,,,,,,,,,,,,,,,\n"},
		{"malformed CSV", header + "\n\"unterminated\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseAWSIAMCredentialReport([]byte(tt.content), nil); err == nil {
				t.Fatal("expected parser error")
			}
		})
	}
}

func TestAWSIAMCollectCredentialReportWaitsForCompletion(t *testing.T) {
	client := &mockAWSIAM{
		credentialGenerateOutputs: []*iam.GenerateCredentialReportOutput{
			{State: iamtypes.ReportStateTypeStarted},
			{State: iamtypes.ReportStateTypeInprogress},
			{State: iamtypes.ReportStateTypeComplete},
		},
	}
	collector := newAWSIAMTestCollector(client, "123456789012")

	report, err := collector.collectCredentialReport(context.Background())
	if err != nil {
		t.Fatalf("collect credential report: %v", err)
	}
	if report == nil || len(report.Users) != 1 {
		t.Fatalf("expected one credential identity, got %#v", report)
	}
	if client.credentialGenerateCalls != 3 {
		t.Fatalf("expected 3 generation calls, got %d", client.credentialGenerateCalls)
	}
	if client.credentialReportCalls != 1 {
		t.Fatalf("expected 1 report retrieval after completion, got %d", client.credentialReportCalls)
	}
}

func TestAWSIAMCollectCredentialReportStopsBeforeGenerationWhenCancelled(t *testing.T) {
	client := &mockAWSIAM{}
	collector := newAWSIAMTestCollector(client, "123456789012")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := collector.collectCredentialReport(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got: %v", err)
	}
	if client.credentialGenerateCalls != 0 {
		t.Fatalf("expected no generation calls, got %d", client.credentialGenerateCalls)
	}
	if client.credentialReportCalls != 0 {
		t.Fatalf("expected no retrieval calls, got %d", client.credentialReportCalls)
	}
}

func TestAWSIAMGetCredentialReportStopsBeforeRetrievalWhenCancelled(t *testing.T) {
	client := &mockAWSIAM{}
	collector := newAWSIAMTestCollector(client, "123456789012")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := collector.getCredentialReport(ctx, 1, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got: %v", err)
	}
	if client.credentialReportCalls != 0 {
		t.Fatalf("expected no retrieval calls, got %d", client.credentialReportCalls)
	}
}

func TestAWSIAMGetCredentialReportRejectsMissingGeneratedTime(t *testing.T) {
	client := &mockAWSIAM{}
	collector := newAWSIAMTestCollector(client, "123456789012")
	client.credentialReport.GeneratedTime = nil

	_, err := collector.getCredentialReport(context.Background(), 1, 0)
	if err == nil {
		t.Fatal("expected missing generation timestamp error")
	}
	if !strings.Contains(err.Error(), "no generation timestamp") {
		t.Fatalf("expected missing generation timestamp error, got: %v", err)
	}
	if client.credentialReportCalls != 1 {
		t.Fatalf("expected one retrieval attempt, got %d", client.credentialReportCalls)
	}
}

func TestAssessAWSIAMEvidenceFreshness(t *testing.T) {
	evaluatedAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		generated  *time.Time
		evaluated  time.Time
		maxAge     time.Duration
		wantStatus AWSIAMEvidenceFreshnessStatus
		wantAge    int64
	}{
		{
			name:       "fresh",
			generated:  timePtr(evaluatedAt.Add(-2 * time.Hour)),
			evaluated:  evaluatedAt,
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessFresh,
			wantAge:    7200,
		},
		{
			name:       "exact maximum age remains fresh",
			generated:  timePtr(evaluatedAt.Add(-4 * time.Hour)),
			evaluated:  evaluatedAt,
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessFresh,
			wantAge:    14400,
		},
		{
			name:       "stale",
			generated:  timePtr(evaluatedAt.Add(-4*time.Hour - time.Second)),
			evaluated:  evaluatedAt,
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessStale,
			wantAge:    14401,
		},
		{
			name:       "future generation timestamp",
			generated:  timePtr(evaluatedAt.Add(time.Minute)),
			evaluated:  evaluatedAt,
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessUnknown,
		},
		{
			name:       "missing generation timestamp",
			evaluated:  evaluatedAt,
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessUnknown,
		},
		{
			name:       "zero evaluation timestamp",
			generated:  timePtr(evaluatedAt),
			maxAge:     4 * time.Hour,
			wantStatus: AWSIAMEvidenceFreshnessUnknown,
		},
		{
			name:       "invalid maximum age",
			generated:  timePtr(evaluatedAt),
			evaluated:  evaluatedAt,
			wantStatus: AWSIAMEvidenceFreshnessUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := assessAWSIAMEvidenceFreshness(tt.generated, tt.evaluated, tt.maxAge)
			if got.Status != tt.wantStatus {
				t.Errorf("status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.AgeSeconds != tt.wantAge {
				t.Errorf("age_seconds = %d, want %d", got.AgeSeconds, tt.wantAge)
			}
			if got.MaxAgeSeconds != int64(tt.maxAge.Seconds()) {
				t.Errorf("max_age_seconds = %d, want %d",
					got.MaxAgeSeconds, int64(tt.maxAge.Seconds()))
			}
		})
	}
}

func timePtr(value time.Time) *time.Time {
	return &value
}
