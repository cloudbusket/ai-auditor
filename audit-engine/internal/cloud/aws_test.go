package cloud

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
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

	if len(inventory.Coverage) != 2 {
		t.Fatalf("coverage entries = %d, want 2", len(inventory.Coverage))
	}

	identityCoverage := inventory.Coverage[0]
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

	if inventory.Coverage[1].Category != "ec2_instances" {
		t.Errorf("second coverage category = %q, want ec2_instances", inventory.Coverage[1].Category)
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

	coverage := inventory.Coverage[0]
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

			coverage := inventory.Coverage[0]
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

	coverage := inventory.Coverage[0]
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
