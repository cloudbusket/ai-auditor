package cloud

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

type mockAWSSTS struct {
	output *sts.GetCallerIdentityOutput
	err    error
	calls  int
}

func (m *mockAWSSTS) GetCallerIdentity(
	_ context.Context,
	_ *sts.GetCallerIdentityInput,
	_ ...func(*sts.Options),
) (*sts.GetCallerIdentityOutput, error) {
	m.calls++
	return m.output, m.err
}

type mockAWSEC2 struct {
	output *ec2.DescribeInstancesOutput
	err    error
	calls  int
}

func (m *mockAWSEC2) DescribeInstances(
	_ context.Context,
	_ *ec2.DescribeInstancesInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeInstancesOutput, error) {
	m.calls++
	return m.output, m.err
}

type mockAWSOrganizations struct {
	organizationOutput *organizations.DescribeOrganizationOutput
	describeErr        error
	pages              map[string]*organizations.ListAccountsOutput
	listErrors         map[string]error
	describeCalls      int
	listCalls          int
	listTokens         []string
}

func (m *mockAWSOrganizations) DescribeOrganization(
	_ context.Context,
	_ *organizations.DescribeOrganizationInput,
	_ ...func(*organizations.Options),
) (*organizations.DescribeOrganizationOutput, error) {
	m.describeCalls++
	return m.organizationOutput, m.describeErr
}

func (m *mockAWSOrganizations) ListAccounts(
	_ context.Context,
	input *organizations.ListAccountsInput,
	_ ...func(*organizations.Options),
) (*organizations.ListAccountsOutput, error) {
	m.listCalls++
	token := ""
	if input.NextToken != nil {
		token = *input.NextToken
	}
	m.listTokens = append(m.listTokens, token)
	if err := m.listErrors[token]; err != nil {
		return nil, err
	}
	return m.pages[token], nil
}

func findAWSCoverage(inventory Inventory, category string) (Coverage, bool) {
	for _, coverage := range inventory.Coverage {
		if coverage.Category == category {
			return coverage, true
		}
	}
	return Coverage{}, false
}

func TestAWSCollectorDiscoverOrganizationsPaginatesAccounts(t *testing.T) {
	joinedAt := time.Date(2025, 3, 14, 9, 26, 53, 0, time.UTC)
	orgMock := &mockAWSOrganizations{
		organizationOutput: &organizations.DescribeOrganizationOutput{
			Organization: &orgtypes.Organization{
				Id:               aws.String("o-example1234"),
				Arn:              aws.String("arn:aws:organizations::111122223333:organization/o-example1234"),
				FeatureSet:       orgtypes.OrganizationFeatureSetAll,
				MasterAccountId:  aws.String("111122223333"),
				MasterAccountArn: aws.String("arn:aws:iam::111122223333:root"),
			},
		},
		pages: map[string]*organizations.ListAccountsOutput{
			"": {
				Accounts: []orgtypes.Account{
					{
						Id:              aws.String("111122223333"),
						Name:            aws.String("management"),
						Arn:             aws.String("arn:aws:iam::111122223333:root"),
						State:           orgtypes.AccountStateActive,
						JoinedMethod:    orgtypes.AccountJoinedMethodCreated,
						JoinedTimestamp: &joinedAt,
						Paths:           []string{"/r-abcd/"},
						Email:           aws.String("must-not-be-collected@example.com"),
					},
				},
				NextToken: aws.String("page-2"),
			},
			"page-2": {
				Accounts: []orgtypes.Account{
					{
						Id:           aws.String("444455556666"),
						Name:         aws.String("workload"),
						State:        orgtypes.AccountStateSuspended,
						JoinedMethod: orgtypes.AccountJoinedMethodInvited,
						Paths:        []string{"/r-abcd/ou-abcd-12345678/"},
					},
				},
			},
		},
	}
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
	}
	ec2Mock := &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}}
	collector := &AWSCollector{
		STSClient: stsMock, EC2Client: ec2Mock,
		OrganizationsClient: orgMock, Region: "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	if orgMock.describeCalls != 1 || orgMock.listCalls != 2 {
		t.Errorf("Organizations calls = describe:%d list:%d, want describe:1 list:2",
			orgMock.describeCalls, orgMock.listCalls)
	}
	if len(orgMock.listTokens) != 2 || orgMock.listTokens[0] != "" || orgMock.listTokens[1] != "page-2" {
		t.Errorf("ListAccounts tokens = %v, want [empty page-2]", orgMock.listTokens)
	}

	metadataCoverage, found := findAWSCoverage(inventory, "organizations_metadata")
	if !found {
		t.Fatal("organizations_metadata coverage not found")
	}
	if metadataCoverage.Status != CoverageCompleted || metadataCoverage.ResourceCount != 1 {
		t.Errorf("metadata coverage = status %q count %d, want completed count 1",
			metadataCoverage.Status, metadataCoverage.ResourceCount)
	}

	accountsCoverage, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accountsCoverage.Status != CoverageCompleted || accountsCoverage.ResourceCount != 2 {
		t.Errorf("accounts coverage = status %q count %d, want completed count 2",
			accountsCoverage.Status, accountsCoverage.ResourceCount)
	}

	var organizationFound bool
	accountsFound := make(map[string]Resource)
	for _, resource := range inventory.Resources {
		switch resource.Type {
		case "aws.organizations.organization":
			organizationFound = true
			if resource.ID != "o-example1234" {
				t.Errorf("organization ID = %q, want o-example1234", resource.ID)
			}
			if resource.Properties["management_account_id"] != "111122223333" {
				t.Errorf("management account ID = %v, want 111122223333",
					resource.Properties["management_account_id"])
			}
		case "aws.organizations.account":
			accountsFound[resource.ID] = resource
			if _, exists := resource.Properties["email"]; exists {
				t.Errorf("account %s unexpectedly contains email property", resource.ID)
			}
		}
	}
	if !organizationFound {
		t.Error("organization resource not found")
	}
	if len(accountsFound) != 2 {
		t.Fatalf("account resources = %d, want 2", len(accountsFound))
	}

	management := accountsFound["111122223333"]
	if management.Name != "management" || management.Properties["state"] != "ACTIVE" {
		t.Errorf("management account resource = %+v", management)
	}
	if management.Properties["arn"] != "arn:aws:iam::111122223333:root" {
		t.Errorf("management account ARN = %v", management.Properties["arn"])
	}
	if management.Properties["joined_timestamp"] != joinedAt.Format(time.RFC3339) {
		t.Errorf("joined timestamp = %v, want %q",
			management.Properties["joined_timestamp"], joinedAt.Format(time.RFC3339))
	}
	if management.Properties["joined_method"] != "CREATED" {
		t.Errorf("joined method = %v, want CREATED", management.Properties["joined_method"])
	}
	if management.Properties["paths"] == nil {
		t.Error("management account paths were not retained")
	}

	workload := accountsFound["444455556666"]
	if workload.Name != "workload" || workload.Properties["state"] != "SUSPENDED" {
		t.Errorf("workload account resource = %+v", workload)
	}
	if stsMock.calls != 1 || ec2Mock.calls != 1 {
		t.Errorf("STS/EC2 calls = %d/%d, want 1/1", stsMock.calls, ec2Mock.calls)
	}
}

func TestAWSCollectorDiscoverOrganizationsNotInUseDoesNotBlockDiscovery(t *testing.T) {
	orgErr := &smithy.GenericAPIError{
		Code:    "AWSOrganizationsNotInUseException",
		Message: "AWS Organizations is not in use",
	}
	orgMock := &mockAWSOrganizations{describeErr: fmt.Errorf("describe organization: %w", orgErr)}
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("990871736731")},
	}
	ec2Mock := &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}}
	collector := &AWSCollector{
		STSClient: stsMock, EC2Client: ec2Mock,
		OrganizationsClient: orgMock, Region: "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	metadataCoverage, found := findAWSCoverage(inventory, "organizations_metadata")
	if !found {
		t.Fatal("organizations_metadata coverage not found")
	}
	if metadataCoverage.Status != CoverageNotConfigured {
		t.Errorf("metadata status = %q, want %q", metadataCoverage.Status, CoverageNotConfigured)
	}

	accountsCoverage, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accountsCoverage.Status != CoverageNotConfigured {
		t.Errorf("accounts status = %q, want %q", accountsCoverage.Status, CoverageNotConfigured)
	}

	if inventory.AccountID != "990871736731" {
		t.Errorf("AccountID = %q, want 990871736731", inventory.AccountID)
	}
	if stsMock.calls != 1 || ec2Mock.calls != 1 {
		t.Errorf("STS/EC2 calls = %d/%d, want 1/1 despite Organizations being disabled",
			stsMock.calls, ec2Mock.calls)
	}
}

func TestAWSCollectorDiscoverRecordsSuccessfulIdentityCoverage(t *testing.T) {
	const accountID = "990871736731"

	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{
			Account: aws.String(accountID),
			Arn:     aws.String("arn:aws:iam::" + accountID + ":user/test"),
		},
	}
	ec2Mock := &mockAWSEC2{
		output: &ec2.DescribeInstancesOutput{},
	}

	collector := &AWSCollector{
		STSClient: stsMock,
		EC2Client: ec2Mock,
		Region:    "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	if inventory.AccountID != accountID {
		t.Errorf("AccountID = %q, want %q", inventory.AccountID, accountID)
	}

	if len(inventory.Coverage) != 4 {
		t.Fatalf("coverage entries = %d, want 4", len(inventory.Coverage))
	}
	for _, category := range []string{"organizations_metadata", "organization_accounts"} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageNotConfigured {
			t.Errorf("%s status = %q, want %q", category, coverage.Status, CoverageNotConfigured)
		}
	}

	identityCoverage, found := findAWSCoverage(inventory, "account_identity")
	if !found {
		t.Fatal("account_identity coverage not found")
	}
	if identityCoverage.Category != "account_identity" {
		t.Errorf("identity category = %q, want account_identity", identityCoverage.Category)
	}
	if identityCoverage.Status != CoverageCompleted {
		t.Errorf("identity status = %q, want %q", identityCoverage.Status, CoverageCompleted)
	}
	if identityCoverage.ResourceCount != 1 {
		t.Errorf("identity resource count = %d, want 1", identityCoverage.ResourceCount)
	}
	if identityCoverage.StartedAt.IsZero() || identityCoverage.CompletedAt.IsZero() {
		t.Error("identity coverage timestamps must be populated")
	}
	if identityCoverage.CompletedAt.Before(identityCoverage.StartedAt) {
		t.Error("identity coverage completed before it started")
	}
	if identityCoverage.Message != "" {
		t.Errorf("identity message = %q, want empty", identityCoverage.Message)
	}

	if _, found := findAWSCoverage(inventory, "ec2_instances"); !found {
		t.Error("ec2_instances coverage not found")
	}
	if stsMock.calls != 1 {
		t.Errorf("STS calls = %d, want 1", stsMock.calls)
	}
	if ec2Mock.calls != 1 {
		t.Errorf("EC2 calls = %d, want 1", ec2Mock.calls)
	}
}

func TestAWSCollectorDiscoverRecordsIdentityAccessDenied(t *testing.T) {
	apiErr := &smithy.GenericAPIError{
		Code:    "AccessDenied",
		Message: "not authorized to perform sts:GetCallerIdentity",
	}

	stsMock := &mockAWSSTS{err: apiErr}
	ec2Mock := &mockAWSEC2{}

	collector := &AWSCollector{
		STSClient: stsMock,
		EC2Client: ec2Mock,
		Region:    "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err == nil {
		t.Fatal("Discover() error = nil, want STS error")
	}
	if !errors.Is(err, apiErr) {
		t.Errorf("Discover() error = %v, want wrapped STS error", err)
	}

	if inventory.AccountID != "" {
		t.Errorf("AccountID = %q, want empty", inventory.AccountID)
	}
	if len(inventory.Coverage) != 1 {
		t.Fatalf("coverage entries = %d, want 1", len(inventory.Coverage))
	}

	coverage, found := findAWSCoverage(inventory, "account_identity")
	if !found {
		t.Fatal("account_identity coverage not found")
	}
	if coverage.Category != "account_identity" {
		t.Errorf("category = %q, want account_identity", coverage.Category)
	}
	if coverage.Status != CoveragePermissionDenied {
		t.Errorf("status = %q, want %q", coverage.Status, CoveragePermissionDenied)
	}
	if coverage.ResourceCount != 0 {
		t.Errorf("resource count = %d, want 0", coverage.ResourceCount)
	}
	if coverage.Message != apiErr.Error() {
		t.Errorf("message = %q, want %q", coverage.Message, apiErr.Error())
	}
	if coverage.StartedAt.IsZero() || coverage.CompletedAt.IsZero() {
		t.Error("identity failure timestamps must be populated")
	}
	if coverage.CompletedAt.Before(coverage.StartedAt) {
		t.Error("identity coverage completed before it started")
	}

	if stsMock.calls != 1 {
		t.Errorf("STS calls = %d, want 1", stsMock.calls)
	}
	if ec2Mock.calls != 0 {
		t.Errorf("EC2 calls = %d, want 0 after STS failure", ec2Mock.calls)
	}
}

func TestAWSCollectorDiscoverRejectsUnresolvedIdentity(t *testing.T) {
	cases := []struct {
		name   string
		output *sts.GetCallerIdentityOutput
	}{
		{name: "nil response"},
		{name: "nil account"},
		{name: "empty account", output: &sts.GetCallerIdentityOutput{Account: aws.String("")}},
		{name: "whitespace account", output: &sts.GetCallerIdentityOutput{Account: aws.String("  \t ")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stsMock := &mockAWSSTS{output: tc.output}
			ec2Mock := &mockAWSEC2{}
			collector := &AWSCollector{
				STSClient: stsMock,
				EC2Client: ec2Mock,
				Region:    "eu-north-1",
			}

			inventory, err := collector.Discover(context.Background(), Config{})
			if err == nil {
				t.Fatal("Discover() error = nil, want unresolved identity error")
			}
			if inventory.AccountID != "" {
				t.Errorf("AccountID = %q, want empty", inventory.AccountID)
			}
			if len(inventory.Coverage) != 1 {
				t.Fatalf("coverage entries = %d, want 1", len(inventory.Coverage))
			}

			coverage, found := findAWSCoverage(inventory, "account_identity")
			if !found {
				t.Fatal("account_identity coverage not found")
			}
			if coverage.Category != "account_identity" {
				t.Errorf("category = %q, want account_identity", coverage.Category)
			}
			if coverage.Status != CoverageError {
				t.Errorf("status = %q, want %q", coverage.Status, CoverageError)
			}
			if coverage.ResourceCount != 0 {
				t.Errorf("resource count = %d, want 0", coverage.ResourceCount)
			}
			if coverage.Message == "" {
				t.Error("coverage message must explain the unresolved identity")
			}
			if coverage.StartedAt.IsZero() || coverage.CompletedAt.IsZero() {
				t.Error("identity coverage timestamps must be populated")
			}
			if stsMock.calls != 1 {
				t.Errorf("STS calls = %d, want 1", stsMock.calls)
			}
			if ec2Mock.calls != 0 {
				t.Errorf("EC2 calls = %d, want 0 for unresolved identity", ec2Mock.calls)
			}
		})
	}
}

func TestAWSCollectorDiscoverRecordsIdentityCoverageForNonAPIError(t *testing.T) {
	stsMock := &mockAWSSTS{
		err: errors.New("transport connection failed"),
	}
	ec2Mock := &mockAWSEC2{}

	collector := &AWSCollector{
		STSClient: stsMock,
		EC2Client: ec2Mock,
		Region:    "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err == nil {
		t.Fatal("Discover() error = nil, want STS error")
	}

	if len(inventory.Coverage) != 1 {
		t.Fatalf("coverage entries = %d, want 1", len(inventory.Coverage))
	}

	coverage, found := findAWSCoverage(inventory, "account_identity")
	if !found {
		t.Fatal("account_identity coverage not found")
	}
	if coverage.Category != "account_identity" {
		t.Errorf("category = %q, want account_identity", coverage.Category)
	}
	if coverage.Status != CoverageError {
		t.Errorf("status = %q, want %q", coverage.Status, CoverageError)
	}
	if coverage.ResourceCount != 0 {
		t.Errorf("resource count = %d, want 0", coverage.ResourceCount)
	}
	if ec2Mock.calls != 0 {
		t.Errorf("EC2 calls = %d, want 0", ec2Mock.calls)
	}
}

func TestAWSCollectorDiscoverOrganizationsDescribeAccessDenied(t *testing.T) {
	apiErr := &smithy.GenericAPIError{
		Code:    "AccessDeniedException",
		Message: "not authorized to describe organization",
	}
	orgMock := &mockAWSOrganizations{describeErr: apiErr}
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
	}
	ec2Mock := &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}}
	collector := &AWSCollector{
		STSClient: stsMock, EC2Client: ec2Mock,
		OrganizationsClient: orgMock, Region: "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	metadata, found := findAWSCoverage(inventory, "organizations_metadata")
	if !found {
		t.Fatal("organizations_metadata coverage not found")
	}
	if metadata.Status != CoveragePermissionDenied {
		t.Errorf("metadata status = %q, want %q", metadata.Status, CoveragePermissionDenied)
	}
	if metadata.Message != apiErr.Error() {
		t.Errorf("metadata message = %q, want %q", metadata.Message, apiErr.Error())
	}

	accounts, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accounts.Status != CoveragePartial {
		t.Errorf("accounts status = %q, want %q", accounts.Status, CoveragePartial)
	}
	if accounts.Message == "" {
		t.Error("accounts coverage should explain why enumeration was not attempted")
	}
	if orgMock.describeCalls != 1 || orgMock.listCalls != 0 {
		t.Errorf("Organizations calls = describe:%d list:%d, want describe:1 list:0",
			orgMock.describeCalls, orgMock.listCalls)
	}
}

func TestAWSCollectorDiscoverOrganizationsPartialPaginationFailure(t *testing.T) {
	apiErr := &smithy.GenericAPIError{
		Code:    "AccessDenied",
		Message: "not authorized to list organization accounts",
	}
	orgMock := &mockAWSOrganizations{
		organizationOutput: &organizations.DescribeOrganizationOutput{
			Organization: &orgtypes.Organization{
				Id: aws.String("o-example1234"),
			},
		},
		pages: map[string]*organizations.ListAccountsOutput{
			"": {
				Accounts: []orgtypes.Account{
					{
						Id:   aws.String("111122223333"),
						Name: aws.String("management"),
					},
				},
				NextToken: aws.String("page-2"),
			},
		},
		listErrors: map[string]error{"page-2": apiErr},
	}
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
	}
	ec2Mock := &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}}
	collector := &AWSCollector{
		STSClient: stsMock, EC2Client: ec2Mock,
		OrganizationsClient: orgMock, Region: "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	accounts, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accounts.Status != CoveragePermissionDenied {
		t.Errorf("accounts status = %q, want %q", accounts.Status, CoveragePermissionDenied)
	}
	if accounts.ResourceCount != 1 {
		t.Errorf("accounts resource count = %d, want 1", accounts.ResourceCount)
	}
	if accounts.Message != apiErr.Error() {
		t.Errorf("accounts message = %q, want %q", accounts.Message, apiErr.Error())
	}

	accountResources := 0
	for _, resource := range inventory.Resources {
		if resource.Type == "aws.organizations.account" {
			accountResources++
		}
	}
	if accountResources != 1 {
		t.Errorf("account resources retained = %d, want 1", accountResources)
	}
	if orgMock.describeCalls != 1 || orgMock.listCalls != 2 {
		t.Errorf("Organizations calls = describe:%d list:%d, want describe:1 list:2",
			orgMock.describeCalls, orgMock.listCalls)
	}
}

func TestAWSCollectorDiscoverOrganizationsRepeatedPaginationToken(t *testing.T) {
	orgMock := &mockAWSOrganizations{
		organizationOutput: &organizations.DescribeOrganizationOutput{
			Organization: &orgtypes.Organization{
				Id: aws.String("o-example1234"),
			},
		},
		pages: map[string]*organizations.ListAccountsOutput{
			"": {
				Accounts: []orgtypes.Account{
					{
						Id:   aws.String("111122223333"),
						Name: aws.String("management"),
					},
				},
				NextToken: aws.String("page-2"),
			},
			"page-2": {
				Accounts: []orgtypes.Account{
					{
						Id:   aws.String("444455556666"),
						Name: aws.String("workload"),
					},
				},
				NextToken: aws.String("page-2"),
			},
		},
	}
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
	}
	ec2Mock := &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}}
	collector := &AWSCollector{
		STSClient: stsMock, EC2Client: ec2Mock,
		OrganizationsClient: orgMock, Region: "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	accounts, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accounts.Status != CoveragePartial {
		t.Errorf("accounts status = %q, want %q", accounts.Status, CoveragePartial)
	}
	if accounts.ResourceCount != 2 {
		t.Errorf("accounts resource count = %d, want 2", accounts.ResourceCount)
	}
	if accounts.Message == "" {
		t.Error("repeated pagination token should be explained in coverage message")
	}
	if orgMock.listCalls != 2 {
		t.Errorf("ListAccounts calls = %d, want 2; repeated token must not be requested again",
			orgMock.listCalls)
	}
	if len(orgMock.listTokens) != 2 ||
		orgMock.listTokens[0] != "" ||
		orgMock.listTokens[1] != "page-2" {
		t.Errorf("ListAccounts tokens = %v, want [empty page-2]", orgMock.listTokens)
	}
}

func TestAWSCollectorDiscoverOrganizationsDeduplicatesAccounts(t *testing.T) {
	orgMock := &mockAWSOrganizations{
		organizationOutput: &organizations.DescribeOrganizationOutput{
			Organization: &orgtypes.Organization{Id: aws.String("o-example1234")},
		},
		pages: map[string]*organizations.ListAccountsOutput{
			"": {
				Accounts: []orgtypes.Account{
					{Id: aws.String("111122223333"), Name: aws.String("management")},
				},
				NextToken: aws.String("page-2"),
			},
			"page-2": {
				Accounts: []orgtypes.Account{
					{Id: aws.String("111122223333"), Name: aws.String("duplicate-management")},
					{Id: aws.String("444455556666"), Name: aws.String("workload")},
				},
			},
		},
	}
	collector := &AWSCollector{
		STSClient: &mockAWSSTS{
			output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
		},
		EC2Client:           &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}},
		OrganizationsClient: orgMock,
		Region:              "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	accounts, found := findAWSCoverage(inventory, "organization_accounts")
	if !found {
		t.Fatal("organization_accounts coverage not found")
	}
	if accounts.Status != CoveragePartial {
		t.Errorf("accounts status = %q, want %q", accounts.Status, CoveragePartial)
	}
	if accounts.ResourceCount != 2 {
		t.Errorf("accounts resource count = %d, want 2 unique accounts", accounts.ResourceCount)
	}
	if !strings.Contains(accounts.Message, "1 duplicate organization account record(s) were skipped") {
		t.Errorf("accounts message = %q, want duplicate-record explanation", accounts.Message)
	}

	accountResources := 0
	for _, resource := range inventory.Resources {
		if resource.Type == "aws.organizations.account" {
			accountResources++
			if resource.ID == "111122223333" && resource.Name != "management" {
				t.Errorf("duplicate replaced original account resource: %+v", resource)
			}
		}
	}
	if accountResources != 2 {
		t.Errorf("account resources = %d, want 2 unique resources", accountResources)
	}
}

func TestAWSCollectorDiscoverOrganizationsPaginationContextInterruption(t *testing.T) {
	cases := []struct {
		name          string
		err           error
		messagePrefix string
	}{
		{
			name:          "deadline exceeded",
			err:           context.DeadlineExceeded,
			messagePrefix: "Organization account enumeration stopped because the scan deadline expired:",
		},
		{
			name:          "context canceled",
			err:           context.Canceled,
			messagePrefix: "Organization account enumeration was canceled before completion:",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orgMock := &mockAWSOrganizations{
				organizationOutput: &organizations.DescribeOrganizationOutput{
					Organization: &orgtypes.Organization{Id: aws.String("o-example1234")},
				},
				pages: map[string]*organizations.ListAccountsOutput{
					"": {
						Accounts: []orgtypes.Account{
							{Id: aws.String("111122223333"), Name: aws.String("management")},
						},
						NextToken: aws.String("page-2"),
					},
				},
				listErrors: map[string]error{"page-2": tc.err},
			}
			collector := &AWSCollector{
				STSClient: &mockAWSSTS{
					output: &sts.GetCallerIdentityOutput{Account: aws.String("111122223333")},
				},
				EC2Client:           &mockAWSEC2{output: &ec2.DescribeInstancesOutput{}},
				OrganizationsClient: orgMock,
				Region:              "eu-north-1",
			}

			inventory, err := collector.Discover(context.Background(), Config{})
			if err != nil {
				t.Fatalf("Discover() returned unexpected error: %v", err)
			}

			accounts, found := findAWSCoverage(inventory, "organization_accounts")
			if !found {
				t.Fatal("organization_accounts coverage not found")
			}
			if accounts.Status != CoveragePartial {
				t.Errorf("accounts status = %q, want %q", accounts.Status, CoveragePartial)
			}
			if accounts.ResourceCount != 1 {
				t.Errorf("accounts resource count = %d, want 1 retained account", accounts.ResourceCount)
			}
			if !strings.HasPrefix(accounts.Message, tc.messagePrefix) {
				t.Errorf("accounts message = %q, want prefix %q", accounts.Message, tc.messagePrefix)
			}
			if orgMock.listCalls != 2 {
				t.Errorf("ListAccounts calls = %d, want 2", orgMock.listCalls)
			}

			accountResources := 0
			for _, resource := range inventory.Resources {
				if resource.Type == "aws.organizations.account" {
					accountResources++
				}
			}
			if accountResources != 1 {
				t.Errorf("retained account resources = %d, want 1", accountResources)
			}
		})
	}
}
