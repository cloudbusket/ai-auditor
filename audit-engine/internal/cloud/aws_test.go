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
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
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

type mockAWSEC2Network struct {
	securityGroupPages  map[string]*ec2.DescribeSecurityGroupsOutput
	routeTablePages     map[string]*ec2.DescribeRouteTablesOutput
	networkACLPages     map[string]*ec2.DescribeNetworkAclsOutput
	securityGroupErrors map[string]error
	routeTableErrors    map[string]error
	networkACLErrors    map[string]error
	securityGroupCalls  int
	routeTableCalls     int
	networkACLCalls     int
	securityGroupTokens []string
	routeTableTokens    []string
	networkACLTokens    []string
	subnetPages         map[string]*ec2.DescribeSubnetsOutput
	subnetErrors        map[string]error
	subnetCalls         int
	subnetTokens        []string
}

func (m *mockAWSEC2Network) DescribeSecurityGroups(
	_ context.Context,
	input *ec2.DescribeSecurityGroupsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeSecurityGroupsOutput, error) {
	m.securityGroupCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.securityGroupTokens = append(m.securityGroupTokens, token)
	if err := m.securityGroupErrors[token]; err != nil {
		return nil, err
	}
	return m.securityGroupPages[token], nil
}

func (m *mockAWSEC2Network) DescribeRouteTables(
	_ context.Context,
	input *ec2.DescribeRouteTablesInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeRouteTablesOutput, error) {
	m.routeTableCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.routeTableTokens = append(m.routeTableTokens, token)
	if err := m.routeTableErrors[token]; err != nil {
		return nil, err
	}
	return m.routeTablePages[token], nil
}

func (m *mockAWSEC2Network) DescribeNetworkAcls(
	_ context.Context,
	input *ec2.DescribeNetworkAclsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeNetworkAclsOutput, error) {
	m.networkACLCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.networkACLTokens = append(m.networkACLTokens, token)
	if err := m.networkACLErrors[token]; err != nil {
		return nil, err
	}
	return m.networkACLPages[token], nil
}

func (m *mockAWSEC2Network) DescribeSubnets(
	_ context.Context,
	input *ec2.DescribeSubnetsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeSubnetsOutput, error) {
	m.subnetCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.subnetTokens = append(m.subnetTokens, token)
	if err := m.subnetErrors[token]; err != nil {
		return nil, err
	}
	return m.subnetPages[token], nil
}

func awsNetworkTestToken(token *string) string {
	if token == nil {
		return ""
	}
	return *token
}

type mockAWSEBS struct {
	volumePages    map[string]*ec2.DescribeVolumesOutput
	snapshotPages  map[string]*ec2.DescribeSnapshotsOutput
	volumeErrors   map[string]error
	snapshotErrors map[string]error
	volumeCalls    int
	snapshotCalls  int
	volumeTokens   []string
	snapshotTokens []string
	snapshotOwners [][]string
}

func (m *mockAWSEBS) DescribeVolumes(
	_ context.Context,
	input *ec2.DescribeVolumesInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeVolumesOutput, error) {
	m.volumeCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.volumeTokens = append(m.volumeTokens, token)
	if err := m.volumeErrors[token]; err != nil {
		return nil, err
	}
	return m.volumePages[token], nil
}

func (m *mockAWSEBS) DescribeSnapshots(
	_ context.Context,
	input *ec2.DescribeSnapshotsInput,
	_ ...func(*ec2.Options),
) (*ec2.DescribeSnapshotsOutput, error) {
	m.snapshotCalls++
	token := awsNetworkTestToken(input.NextToken)
	m.snapshotTokens = append(m.snapshotTokens, token)
	m.snapshotOwners = append(m.snapshotOwners, append([]string(nil), input.OwnerIds...))
	if err := m.snapshotErrors[token]; err != nil {
		return nil, err
	}
	return m.snapshotPages[token], nil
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

type mockAWSS3Discovery struct {
	pages      map[string]*s3.ListBucketsOutput
	listErrors map[string]error
	calls      int
	tokens     []string
	maxBuckets []int32
}

func (m *mockAWSS3Discovery) ListBuckets(
	_ context.Context,
	input *s3.ListBucketsInput,
	_ ...func(*s3.Options),
) (*s3.ListBucketsOutput, error) {
	m.calls++
	token := awsNetworkTestToken(input.ContinuationToken)
	m.tokens = append(m.tokens, token)
	if input.MaxBuckets != nil {
		m.maxBuckets = append(m.maxBuckets, *input.MaxBuckets)
	}
	if err := m.listErrors[token]; err != nil {
		return nil, err
	}
	return m.pages[token], nil
}

type mockAWSS3BucketConfig struct {
	publicAccessBlockOutput *s3.GetPublicAccessBlockOutput
	policyStatusOutput      *s3.GetBucketPolicyStatusOutput
	encryptionOutput        *s3.GetBucketEncryptionOutput
	versioningOutput        *s3.GetBucketVersioningOutput
	loggingOutput           *s3.GetBucketLoggingOutput
	ownershipOutput         *s3.GetBucketOwnershipControlsOutput

	publicAccessBlockErr error
	policyStatusErr      error
	encryptionErr        error
	versioningErr        error
	loggingErr           error
	ownershipErr         error

	publicAccessBlockCalls int
	policyStatusCalls      int
	encryptionCalls        int
	versioningCalls        int
	loggingCalls           int
	ownershipCalls         int

	bucketNames []string
	owners      []string
}

func (m *mockAWSS3BucketConfig) record(bucket, owner *string) {
	m.bucketNames = append(m.bucketNames, aws.ToString(bucket))
	m.owners = append(m.owners, aws.ToString(owner))
}

func (m *mockAWSS3BucketConfig) GetPublicAccessBlock(
	_ context.Context, input *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options),
) (*s3.GetPublicAccessBlockOutput, error) {
	m.publicAccessBlockCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.publicAccessBlockOutput, m.publicAccessBlockErr
}

func (m *mockAWSS3BucketConfig) GetBucketPolicyStatus(
	_ context.Context, input *s3.GetBucketPolicyStatusInput, _ ...func(*s3.Options),
) (*s3.GetBucketPolicyStatusOutput, error) {
	m.policyStatusCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.policyStatusOutput, m.policyStatusErr
}

func (m *mockAWSS3BucketConfig) GetBucketEncryption(
	_ context.Context, input *s3.GetBucketEncryptionInput, _ ...func(*s3.Options),
) (*s3.GetBucketEncryptionOutput, error) {
	m.encryptionCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.encryptionOutput, m.encryptionErr
}

func (m *mockAWSS3BucketConfig) GetBucketVersioning(
	_ context.Context, input *s3.GetBucketVersioningInput, _ ...func(*s3.Options),
) (*s3.GetBucketVersioningOutput, error) {
	m.versioningCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.versioningOutput, m.versioningErr
}

func (m *mockAWSS3BucketConfig) GetBucketLogging(
	_ context.Context, input *s3.GetBucketLoggingInput, _ ...func(*s3.Options),
) (*s3.GetBucketLoggingOutput, error) {
	m.loggingCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.loggingOutput, m.loggingErr
}

func (m *mockAWSS3BucketConfig) GetBucketOwnershipControls(
	_ context.Context, input *s3.GetBucketOwnershipControlsInput, _ ...func(*s3.Options),
) (*s3.GetBucketOwnershipControlsOutput, error) {
	m.ownershipCalls++
	m.record(input.Bucket, input.ExpectedBucketOwner)
	return m.ownershipOutput, m.ownershipErr
}

func TestAWSCollectorDiscoverS3BucketConfiguration(t *testing.T) {
	const (
		accountID    = "990871736731"
		bucketName   = "audit-evidence"
		bucketRegion = "ap-south-1"
	)

	configMock := &mockAWSS3BucketConfig{
		publicAccessBlockOutput: &s3.GetPublicAccessBlockOutput{
			PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
				BlockPublicAcls:       aws.Bool(true),
				IgnorePublicAcls:      aws.Bool(true),
				BlockPublicPolicy:     aws.Bool(true),
				RestrictPublicBuckets: aws.Bool(true),
			},
		},
		policyStatusOutput: &s3.GetBucketPolicyStatusOutput{
			PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(false)},
		},
		encryptionOutput: &s3.GetBucketEncryptionOutput{
			ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
				Rules: []s3types.ServerSideEncryptionRule{
					{
						ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{
							SSEAlgorithm:   s3types.ServerSideEncryption("aws:kms"),
							KMSMasterKeyID: aws.String("arn:aws:kms:ap-south-1:990871736731:key/example"),
						},
						BucketKeyEnabled: aws.Bool(true),
					},
				},
			},
		},
		versioningOutput: &s3.GetBucketVersioningOutput{
			Status: s3types.BucketVersioningStatusEnabled,
		},
		loggingOutput: &s3.GetBucketLoggingOutput{
			LoggingEnabled: &s3types.LoggingEnabled{
				TargetBucket: aws.String("audit-log-archive"),
				TargetPrefix: aws.String("s3-access/"),
			},
		},
		ownershipOutput: &s3.GetBucketOwnershipControlsOutput{
			OwnershipControls: &s3types.OwnershipControls{
				Rules: []s3types.OwnershipControlsRule{
					{ObjectOwnership: s3types.ObjectOwnership("BucketOwnerEnforced")},
				},
			},
		},
	}

	var requestedRegions []string
	collector := &AWSCollector{
		Region: "eu-north-1",
		S3ClientFactory: func(region string) AWSS3BucketConfigAPI {
			requestedRegions = append(requestedRegions, region)
			return configMock
		},
	}

	inventory := Inventory{
		AccountID: accountID,
		Resources: []Resource{
			{
				ID:       bucketName,
				Name:     bucketName,
				Type:     "aws.s3.bucket",
				Provider: ProviderAWS,
				Region:   bucketRegion,
			},
		},
	}

	collector.discoverS3BucketConfiguration(context.Background(), &inventory)

	if len(requestedRegions) != 1 || requestedRegions[0] != bucketRegion {
		t.Errorf("regional factory calls = %v, want [%s]", requestedRegions, bucketRegion)
	}

	calls := []struct {
		name string
		got  int
	}{
		{"GetPublicAccessBlock", configMock.publicAccessBlockCalls},
		{"GetBucketPolicyStatus", configMock.policyStatusCalls},
		{"GetBucketEncryption", configMock.encryptionCalls},
		{"GetBucketVersioning", configMock.versioningCalls},
		{"GetBucketLogging", configMock.loggingCalls},
		{"GetBucketOwnershipControls", configMock.ownershipCalls},
	}
	for _, call := range calls {
		if call.got != 1 {
			t.Errorf("%s calls = %d, want 1", call.name, call.got)
		}
	}

	if len(configMock.bucketNames) != 6 || len(configMock.owners) != 6 {
		t.Fatalf("recorded request buckets/owners = %d/%d, want 6/6",
			len(configMock.bucketNames), len(configMock.owners))
	}
	for i := range configMock.bucketNames {
		if configMock.bucketNames[i] != bucketName {
			t.Errorf("request %d bucket = %q, want %q", i, configMock.bucketNames[i], bucketName)
		}
		if configMock.owners[i] != accountID {
			t.Errorf("request %d expected owner = %q, want %q", i, configMock.owners[i], accountID)
		}
	}

	properties := inventory.Resources[0].Properties
	for _, key := range []string{
		"public_access_block",
		"policy_status",
		"encryption",
		"versioning",
		"logging",
		"ownership_controls",
	} {
		if _, found := properties[key]; !found {
			t.Errorf("bucket property %q was not populated", key)
		}
	}

	for _, category := range []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted {
			t.Errorf("%s status = %q, want %q (message: %s)",
				category, coverage.Status, CoverageCompleted, coverage.Message)
		}
		if coverage.ResourceCount != 1 {
			t.Errorf("%s resource count = %d, want 1", category, coverage.ResourceCount)
		}
	}
}

func TestAWSCollectorDiscoverS3BucketConfigurationAbsent(t *testing.T) {
	const (
		bucketName   = "audit-evidence"
		bucketRegion = "ap-south-1"
	)

	configMock := &mockAWSS3BucketConfig{
		publicAccessBlockErr: &smithy.GenericAPIError{
			Code: "NoSuchPublicAccessBlockConfiguration",
		},
		policyStatusErr: &smithy.GenericAPIError{
			Code: "NoSuchBucketPolicy",
		},
		encryptionErr: &smithy.GenericAPIError{
			Code: "ServerSideEncryptionConfigurationNotFoundError",
		},
		versioningOutput: &s3.GetBucketVersioningOutput{},
		loggingOutput:    &s3.GetBucketLoggingOutput{},
		ownershipErr: &smithy.GenericAPIError{
			Code: "OwnershipControlsNotFoundError",
		},
	}

	collector := &AWSCollector{
		S3ClientFactory: func(region string) AWSS3BucketConfigAPI {
			if region != bucketRegion {
				t.Errorf("regional client requested for %q, want %q", region, bucketRegion)
			}
			return configMock
		},
	}

	inventory := Inventory{
		Resources: []Resource{
			{
				ID:       bucketName,
				Name:     bucketName,
				Type:     "aws.s3.bucket",
				Provider: ProviderAWS,
				Region:   bucketRegion,
			},
		},
	}

	collector.discoverS3BucketConfiguration(context.Background(), &inventory)

	properties := inventory.Resources[0].Properties

	for _, key := range []string{
		"public_access_block",
		"policy_status",
		"encryption",
		"ownership_controls",
	} {
		value, found := properties[key]
		if !found {
			t.Errorf("bucket property %q was not populated", key)
			continue
		}

		config, ok := value.(map[string]any)
		if !ok {
			t.Errorf("bucket property %q has type %T, want map[string]any", key, value)
			continue
		}
		if configured, ok := config["configured"].(bool); !ok || configured {
			t.Errorf("bucket property %q configured = %v, want false", key, config["configured"])
		}
	}

	encryption, ok := properties["encryption"].(map[string]any)
	if ok {
		rules, ok := encryption["rules"].([]map[string]any)
		if !ok || len(rules) != 0 {
			t.Errorf("encryption rules = %v, want empty []map[string]any", encryption["rules"])
		}
	}

	ownership, ok := properties["ownership_controls"].(map[string]any)
	if ok {
		rules, ok := ownership["rules"].([]string)
		if !ok || len(rules) != 0 {
			t.Errorf("ownership rules = %v, want empty []string", ownership["rules"])
		}
	}

	versioning, ok := properties["versioning"].(map[string]any)
	if !ok {
		t.Errorf("versioning property has type %T, want map[string]any", properties["versioning"])
	} else if configured, ok := versioning["configured"].(bool); !ok || configured {
		t.Errorf("versioning configured = %v, want false", versioning["configured"])
	}

	logging, ok := properties["logging"].(map[string]any)
	if !ok {
		t.Errorf("logging property has type %T, want map[string]any", properties["logging"])
	} else if enabled, ok := logging["enabled"].(bool); !ok || enabled {
		t.Errorf("logging enabled = %v, want false", logging["enabled"])
	}

	for _, category := range []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted {
			t.Errorf("%s status = %q, want %q (message: %s)",
				category, coverage.Status, CoverageCompleted, coverage.Message)
		}
		if coverage.ResourceCount != 1 {
			t.Errorf("%s resource count = %d, want 1", category, coverage.ResourceCount)
		}
	}
}

func TestAWSCollectorDiscoverS3BucketConfigurationNilResponses(t *testing.T) {
	const (
		bucketName   = "audit-evidence"
		bucketRegion = "ap-south-1"
	)

	configMock := &mockAWSS3BucketConfig{
		versioningOutput: &s3.GetBucketVersioningOutput{},
		loggingOutput:    &s3.GetBucketLoggingOutput{},
	}

	collector := &AWSCollector{
		S3ClientFactory: func(region string) AWSS3BucketConfigAPI {
			if region != bucketRegion {
				t.Errorf("regional client requested for %q, want %q", region, bucketRegion)
			}
			return configMock
		},
	}

	inventory := Inventory{
		Resources: []Resource{
			{
				ID:       bucketName,
				Name:     bucketName,
				Type:     "aws.s3.bucket",
				Provider: ProviderAWS,
				Region:   bucketRegion,
			},
		},
	}

	collector.discoverS3BucketConfiguration(context.Background(), &inventory)

	errorCategories := []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_ownership_controls",
	}
	for _, category := range errorCategories {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageError {
			t.Errorf("%s status = %q, want %q (message: %s)",
				category, coverage.Status, CoverageError, coverage.Message)
		}
		if coverage.ResourceCount != 0 {
			t.Errorf("%s resource count = %d, want 0", category, coverage.ResourceCount)
		}
	}

	for _, category := range []string{"s3_versioning", "s3_logging"} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted {
			t.Errorf("%s status = %q, want %q (message: %s)",
				category, coverage.Status, CoverageCompleted, coverage.Message)
		}
		if coverage.ResourceCount != 1 {
			t.Errorf("%s resource count = %d, want 1", category, coverage.ResourceCount)
		}
	}
}

func TestAWSCollectorDiscoverS3BucketConfigurationFailureIsolation(t *testing.T) {
	const (
		bucketName   = "audit-evidence"
		bucketRegion = "ap-south-1"
	)

	configMock := &mockAWSS3BucketConfig{
		publicAccessBlockOutput: &s3.GetPublicAccessBlockOutput{
			PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
				BlockPublicAcls:       aws.Bool(true),
				IgnorePublicAcls:      aws.Bool(true),
				BlockPublicPolicy:     aws.Bool(true),
				RestrictPublicBuckets: aws.Bool(true),
			},
		},
		policyStatusOutput: &s3.GetBucketPolicyStatusOutput{
			PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(false)},
		},
		encryptionErr: &smithy.GenericAPIError{
			Code: "AccessDenied", Message: "encryption configuration access denied",
		},
		versioningOutput: &s3.GetBucketVersioningOutput{
			Status: s3types.BucketVersioningStatusEnabled,
		},
		loggingOutput: &s3.GetBucketLoggingOutput{
			LoggingEnabled: &s3types.LoggingEnabled{
				TargetBucket: aws.String("audit-log-archive"),
			},
		},
		ownershipOutput: &s3.GetBucketOwnershipControlsOutput{
			OwnershipControls: &s3types.OwnershipControls{
				Rules: []s3types.OwnershipControlsRule{
					{ObjectOwnership: s3types.ObjectOwnership("BucketOwnerEnforced")},
				},
			},
		},
	}

	collector := &AWSCollector{
		S3ClientFactory: func(region string) AWSS3BucketConfigAPI {
			if region != bucketRegion {
				t.Errorf("regional client requested for %q, want %q", region, bucketRegion)
			}
			return configMock
		},
	}

	inventory := Inventory{
		Resources: []Resource{
			{
				ID:       bucketName,
				Name:     bucketName,
				Type:     "aws.s3.bucket",
				Provider: ProviderAWS,
				Region:   bucketRegion,
			},
		},
	}

	collector.discoverS3BucketConfiguration(context.Background(), &inventory)

	if _, found := inventory.Resources[0].Properties["encryption"]; found {
		t.Error("encryption property was populated despite AccessDenied")
	}

	for _, category := range []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted {
			t.Errorf("%s status = %q, want %q (message: %s)",
				category, coverage.Status, CoverageCompleted, coverage.Message)
		}
		if coverage.ResourceCount != 1 {
			t.Errorf("%s resource count = %d, want 1", category, coverage.ResourceCount)
		}
	}

	encryptionCoverage, found := findAWSCoverage(inventory, "s3_encryption")
	if !found {
		t.Fatal("s3_encryption coverage not found")
	}
	if encryptionCoverage.Status != CoveragePermissionDenied {
		t.Errorf("s3_encryption status = %q, want %q",
			encryptionCoverage.Status, CoveragePermissionDenied)
	}
	if encryptionCoverage.ResourceCount != 0 {
		t.Errorf("s3_encryption resource count = %d, want 0", encryptionCoverage.ResourceCount)
	}
	if !strings.Contains(encryptionCoverage.Message, "AccessDenied") {
		t.Errorf("s3_encryption message = %q, want AccessDenied detail", encryptionCoverage.Message)
	}
}

func TestAWSCollectorDiscoverS3BucketsWithPagination(t *testing.T) {
	next := "page-2"
	created := time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)

	s3Mock := &mockAWSS3Discovery{
		pages: map[string]*s3.ListBucketsOutput{
			"": {
				Buckets: []s3types.Bucket{
					{
						Name:         aws.String("audit-evidence"),
						BucketArn:    aws.String("arn:aws:s3:::audit-evidence"),
						BucketRegion: aws.String("eu-north-1"),
						CreationDate: &created,
					},
				},
				ContinuationToken: &next,
			},
			"page-2": {
				Buckets: []s3types.Bucket{
					{
						Name:         aws.String("audit-logs"),
						BucketRegion: aws.String("ap-south-1"),
					},
					{
						Name: aws.String("region-unknown"),
					},
				},
			},
		},
	}

	inventory := Inventory{}
	collector := &AWSCollector{S3Client: s3Mock, Region: "eu-north-1"}
	collector.discoverS3(context.Background(), &inventory)

	if s3Mock.calls != 2 {
		t.Fatalf("ListBuckets calls = %d, want 2", s3Mock.calls)
	}
	if got, want := strings.Join(s3Mock.tokens, ","), ",page-2"; got != want {
		t.Errorf("ListBuckets tokens = %q, want %q", got, want)
	}
	if len(s3Mock.maxBuckets) != 2 || s3Mock.maxBuckets[0] != 1000 || s3Mock.maxBuckets[1] != 1000 {
		t.Errorf("MaxBuckets values = %v, want [1000 1000]", s3Mock.maxBuckets)
	}
	if len(inventory.Resources) != 3 {
		t.Fatalf("resources = %d, want 3", len(inventory.Resources))
	}

	wantRegions := map[string]string{
		"audit-evidence": "eu-north-1",
		"audit-logs":     "ap-south-1",
		"region-unknown": "",
	}
	for _, resource := range inventory.Resources {
		if resource.Type != "aws.s3.bucket" {
			t.Errorf("%s type = %q, want aws.s3.bucket", resource.ID, resource.Type)
		}
		if resource.Region != wantRegions[resource.ID] {
			t.Errorf("%s region = %q, want %q", resource.ID, resource.Region, wantRegions[resource.ID])
		}
	}
	if got := inventory.Resources[0].Properties["bucket_arn"]; got != "arn:aws:s3:::audit-evidence" {
		t.Errorf("bucket ARN = %#v", got)
	}
	if got := inventory.Resources[0].Properties["creation_date"]; got != created.Format(time.RFC3339) {
		t.Errorf("creation date = %#v, want %q", got, created.Format(time.RFC3339))
	}

	coverage, found := findAWSCoverage(inventory, "s3_buckets")
	if !found {
		t.Fatal("s3_buckets coverage not found")
	}
	if coverage.Status != CoverageCompleted || coverage.ResourceCount != 3 {
		t.Errorf("S3 coverage = %s/%d, want completed/3", coverage.Status, coverage.ResourceCount)
	}
}

func TestAWSCollectorDiscoverS3EmptyListing(t *testing.T) {
	s3Mock := &mockAWSS3Discovery{
		pages: map[string]*s3.ListBucketsOutput{
			"": {},
		},
	}
	inventory := Inventory{}
	(&AWSCollector{S3Client: s3Mock}).discoverS3(context.Background(), &inventory)

	coverage, found := findAWSCoverage(inventory, "s3_buckets")
	if !found {
		t.Fatal("s3_buckets coverage not found")
	}
	if coverage.Status != CoverageNoData {
		t.Errorf("S3 coverage status = %s, want no_data", coverage.Status)
	}
	if len(inventory.Resources) != 0 {
		t.Errorf("resources = %d, want 0", len(inventory.Resources))
	}
}

func TestAWSCollectorDiscoverS3RepeatedContinuationToken(t *testing.T) {
	next := "page-2"
	s3Mock := &mockAWSS3Discovery{
		pages: map[string]*s3.ListBucketsOutput{
			"": {
				Buckets:           []s3types.Bucket{{Name: aws.String("first-bucket")}},
				ContinuationToken: &next,
			},
			"page-2": {
				Buckets:           []s3types.Bucket{{Name: aws.String("second-bucket")}},
				ContinuationToken: &next,
			},
		},
	}
	inventory := Inventory{}
	(&AWSCollector{S3Client: s3Mock}).discoverS3(context.Background(), &inventory)

	coverage, found := findAWSCoverage(inventory, "s3_buckets")
	if !found {
		t.Fatal("s3_buckets coverage not found")
	}
	if coverage.Status != CoveragePartial {
		t.Errorf("S3 coverage status = %s, want partial", coverage.Status)
	}
	if len(inventory.Resources) != 2 {
		t.Errorf("resources = %d, want 2", len(inventory.Resources))
	}
}

func TestAWSCollectorDiscoverS3LaterPageFailurePreservesResults(t *testing.T) {
	next := "page-2"
	s3Mock := &mockAWSS3Discovery{
		pages: map[string]*s3.ListBucketsOutput{
			"": {
				Buckets:           []s3types.Bucket{{Name: aws.String("first-bucket")}},
				ContinuationToken: &next,
			},
		},
		listErrors: map[string]error{
			"page-2": errors.New("simulated S3 listing failure"),
		},
	}
	inventory := Inventory{}
	(&AWSCollector{S3Client: s3Mock}).discoverS3(context.Background(), &inventory)

	if len(inventory.Resources) != 1 || inventory.Resources[0].ID != "first-bucket" {
		t.Errorf("resources after later-page failure = %#v, want first-bucket preserved", inventory.Resources)
	}
	coverage, found := findAWSCoverage(inventory, "s3_buckets")
	if !found {
		t.Fatal("s3_buckets coverage not found")
	}
	if coverage.Status != CoveragePartial || coverage.ResourceCount != 1 {
		t.Errorf("S3 coverage = %s/%d, want partial/1", coverage.Status, coverage.ResourceCount)
	}
}

func TestAWSPropagateS3BucketDiscoveryCoverage(t *testing.T) {
	categories := []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	}

	testCases := []struct {
		name            string
		discoveryStatus CoverageStatus
		configStatus    CoverageStatus
		wantStatus      CoverageStatus
	}{
		{
			name:            "partial discovery propagates to completed configuration",
			discoveryStatus: CoveragePartial,
			configStatus:    CoverageCompleted,
			wantStatus:      CoveragePartial,
		},
		{
			name:            "permission denied propagates to no-data configuration",
			discoveryStatus: CoveragePermissionDenied,
			configStatus:    CoverageNoData,
			wantStatus:      CoveragePermissionDenied,
		},
		{
			name:            "category-specific permission failure is preserved",
			discoveryStatus: CoveragePartial,
			configStatus:    CoveragePermissionDenied,
			wantStatus:      CoveragePermissionDenied,
		},
		{
			name:            "partial category status is not downgraded",
			discoveryStatus: CoverageError,
			configStatus:    CoveragePartial,
			wantStatus:      CoveragePartial,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			inventory := Inventory{
				Coverage: []Coverage{
					{
						Category: "s3_buckets",
						Status:   tc.discoveryStatus,
						Message:  "simulated bucket enumeration issue",
					},
				},
			}
			for _, category := range categories {
				inventory.Coverage = append(inventory.Coverage, Coverage{
					Category: category,
					Status:   tc.configStatus,
					Message:  "configuration inspection result",
				})
			}

			awsPropagateS3BucketDiscoveryCoverage(&inventory)

			for _, category := range categories {
				coverage, found := findAWSCoverage(inventory, category)
				if !found {
					t.Errorf("%s coverage not found", category)
					continue
				}
				if coverage.Status != tc.wantStatus {
					t.Errorf("%s status = %q, want %q",
						category, coverage.Status, tc.wantStatus)
				}
				if !strings.Contains(coverage.Message, "simulated bucket enumeration issue") {
					t.Errorf("%s message = %q, missing discovery context",
						category, coverage.Message)
				}
			}
		})
	}
}

func TestAWSCollectorDiscoverS3ConfigurationDoesNotHideDiscoveryFailure(t *testing.T) {
	inventory := Inventory{
		Coverage: []Coverage{
			{
				Category: "s3_buckets",
				Status:   CoveragePermissionDenied,
				Message:  "ListBuckets access denied",
			},
		},
	}

	collector := &AWSCollector{
		S3ClientFactory: func(region string) AWSS3BucketConfigAPI {
			t.Fatalf("regional client factory called unexpectedly for region %q", region)
			return nil
		},
	}

	collector.discoverS3BucketConfiguration(context.Background(), &inventory)

	categories := []string{
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	}
	for _, category := range categories {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoveragePermissionDenied {
			t.Errorf("%s status = %q, want %q",
				category, coverage.Status, CoveragePermissionDenied)
		}
		if !strings.Contains(coverage.Message, "ListBuckets access denied") {
			t.Errorf("%s message = %q, missing bucket discovery failure",
				category, coverage.Message)
		}
	}
}

func findAWSCoverage(inventory Inventory, category string) (Coverage, bool) {
	for _, coverage := range inventory.Coverage {
		if coverage.Category == category {
			return coverage, true
		}
	}
	return Coverage{}, false
}

func TestAWSCollectorDiscoverEBSResourcesWithPagination(t *testing.T) {
	next := "page-2"

	ebsMock := &mockAWSEBS{
		volumePages: map[string]*ec2.DescribeVolumesOutput{
			"": {
				Volumes: []ec2types.Volume{
					{
						VolumeId:         aws.String("vol-001"),
						Size:             aws.Int32(100),
						VolumeType:       ec2types.VolumeTypeGp3,
						State:            ec2types.VolumeStateInUse,
						Encrypted:        aws.Bool(true),
						KmsKeyId:         aws.String("arn:aws:kms:eu-north-1:123456789012:key/test-key"),
						AvailabilityZone: aws.String("eu-north-1a"),
						Tags: []ec2types.Tag{
							{Key: aws.String("Environment"), Value: aws.String("production")},
						},
						Attachments: []ec2types.VolumeAttachment{
							{
								VolumeId:            aws.String("vol-001"),
								InstanceId:          aws.String("i-001"),
								Device:              aws.String("/dev/sda1"),
								State:               ec2types.VolumeAttachmentStateAttached,
								DeleteOnTermination: aws.Bool(true),
							},
						},
					},
				},
				NextToken: &next,
			},
			"page-2": {
				Volumes: []ec2types.Volume{
					{
						VolumeId:   aws.String("vol-002"),
						Size:       aws.Int32(50),
						VolumeType: ec2types.VolumeTypeGp3,
						State:      ec2types.VolumeStateAvailable,
					},
				},
			},
		},
		snapshotPages: map[string]*ec2.DescribeSnapshotsOutput{
			"": {
				Snapshots: []ec2types.Snapshot{
					{
						SnapshotId: aws.String("snap-001"),
						VolumeId:   aws.String("vol-001"),
						State:      ec2types.SnapshotStateCompleted,
						Encrypted:  aws.Bool(true),
						KmsKeyId:   aws.String("arn:aws:kms:eu-north-1:123456789012:key/snapshot-key"),
						AssociatedKmsKeys: []ec2types.AssociatedKmsKey{
							{KmsKeyId: aws.String("arn:aws:kms:eu-north-1:123456789012:key/associated-key")},
						},
						VolumeSize: aws.Int32(100),
						Tags: []ec2types.Tag{
							{Key: aws.String("Backup"), Value: aws.String("daily")},
						},
					},
				},
				NextToken: &next,
			},
			"page-2": {
				Snapshots: []ec2types.Snapshot{
					{
						SnapshotId: aws.String("snap-002"),
						VolumeId:   aws.String("vol-002"),
						State:      ec2types.SnapshotStateCompleted,
					},
				},
			},
		},
		volumeErrors:   map[string]error{},
		snapshotErrors: map[string]error{},
	}

	collector := &AWSCollector{EBSClient: ebsMock}
	inventory := Inventory{Provider: ProviderAWS}

	collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

	if ebsMock.volumeCalls != 2 || ebsMock.snapshotCalls != 2 {
		t.Fatalf("EBS calls = volumes:%d snapshots:%d, want 2 each",
			ebsMock.volumeCalls, ebsMock.snapshotCalls)
	}

	if len(ebsMock.volumeTokens) != 2 ||
		ebsMock.volumeTokens[0] != "" ||
		ebsMock.volumeTokens[1] != "page-2" {
		t.Errorf("volume pagination tokens = %v, want [ page-2]", ebsMock.volumeTokens)
	}

	if len(ebsMock.snapshotTokens) != 2 ||
		ebsMock.snapshotTokens[0] != "" ||
		ebsMock.snapshotTokens[1] != "page-2" {
		t.Errorf("snapshot pagination tokens = %v, want [ page-2]", ebsMock.snapshotTokens)
	}

	if len(ebsMock.snapshotOwners) != 2 {
		t.Fatalf("snapshot owner filters recorded = %d, want 2", len(ebsMock.snapshotOwners))
	}
	for i, owners := range ebsMock.snapshotOwners {
		if len(owners) != 1 || owners[0] != "self" {
			t.Errorf("snapshot request %d OwnerIds = %v, want [self]", i+1, owners)
		}
	}

	if len(inventory.Resources) != 4 {
		t.Fatalf("resources = %d, want 4", len(inventory.Resources))
	}

	resources := make(map[string]Resource, len(inventory.Resources))
	for _, resource := range inventory.Resources {
		resources[resource.ID] = resource
		if resource.Provider != ProviderAWS || resource.Region != "eu-north-1" {
			t.Errorf("%s provider/region = %q/%q, want aws/eu-north-1",
				resource.ID, resource.Provider, resource.Region)
		}
	}

	volume, found := resources["vol-001"]
	if !found {
		t.Fatal("first-page volume vol-001 was not collected")
	}
	if volume.Type != "aws.ec2.volume" {
		t.Errorf("volume type = %q, want aws.ec2.volume", volume.Type)
	}
	if volume.Labels["Environment"] != "production" {
		t.Errorf("volume Environment tag = %q, want production", volume.Labels["Environment"])
	}
	if volume.Properties["size_gib"] != int32(100) {
		t.Errorf("volume size_gib = %v, want 100", volume.Properties["size_gib"])
	}
	attachments, ok := volume.Properties["attachments"].([]map[string]any)
	if !ok || len(attachments) != 1 {
		t.Fatalf("volume attachments = %#v, want one normalized attachment", volume.Properties["attachments"])
	}
	if attachments[0]["instance_id"] != "i-001" ||
		attachments[0]["device"] != "/dev/sda1" ||
		attachments[0]["delete_on_termination"] != true {
		t.Errorf("volume attachment metadata = %#v", attachments[0])
	}

	snapshot, found := resources["snap-001"]
	if !found {
		t.Fatal("first-page snapshot snap-001 was not collected")
	}
	if snapshot.Type != "aws.ec2.snapshot" {
		t.Errorf("snapshot type = %q, want aws.ec2.snapshot", snapshot.Type)
	}
	if snapshot.Labels["Backup"] != "daily" {
		t.Errorf("snapshot Backup tag = %q, want daily", snapshot.Labels["Backup"])
	}
	if snapshot.Properties["encrypted"] != true {
		t.Errorf("snapshot encrypted = %v, want true", snapshot.Properties["encrypted"])
	}
	associatedKeys, ok := snapshot.Properties["associated_kms_keys"].([]string)
	if !ok || len(associatedKeys) != 1 ||
		associatedKeys[0] != "arn:aws:kms:eu-north-1:123456789012:key/associated-key" {
		t.Errorf("snapshot associated_kms_keys = %#v", snapshot.Properties["associated_kms_keys"])
	}

	for _, category := range []string{"ec2_volumes", "ec2_snapshots"} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted {
			t.Errorf("%s status = %q, want %q", category, coverage.Status, CoverageCompleted)
		}
		if coverage.ResourceCount != 2 {
			t.Errorf("%s resource count = %d, want 2", category, coverage.ResourceCount)
		}
	}
}

func TestAWSVolumeAndSnapshotResourcePreserveOptionalBooleans(t *testing.T) {
	volume := awsVolumeResource(ec2types.Volume{
		VolumeId:           aws.String("vol-optional-bools"),
		Encrypted:          aws.Bool(true),
		MultiAttachEnabled: aws.Bool(false),
		FastRestored:       nil,
		Attachments: []ec2types.VolumeAttachment{
			{
				InstanceId:          aws.String("i-optional-bools"),
				DeleteOnTermination: nil,
			},
		},
	}, "eu-north-1")

	if volume.Properties["encrypted"] != true {
		t.Errorf("volume encrypted = %#v, want true", volume.Properties["encrypted"])
	}
	if volume.Properties["multi_attach_enabled"] != false {
		t.Errorf("volume multi_attach_enabled = %#v, want false", volume.Properties["multi_attach_enabled"])
	}
	if volume.Properties["fast_restored"] != nil {
		t.Errorf("volume fast_restored = %#v, want nil for unknown", volume.Properties["fast_restored"])
	}

	attachments, ok := volume.Properties["attachments"].([]map[string]any)
	if !ok || len(attachments) != 1 {
		t.Fatalf("volume attachments = %#v, want one attachment", volume.Properties["attachments"])
	}
	if attachments[0]["delete_on_termination"] != nil {
		t.Errorf("attachment delete_on_termination = %#v, want nil for unknown",
			attachments[0]["delete_on_termination"])
	}

	snapshot := awsSnapshotResource(ec2types.Snapshot{
		SnapshotId: aws.String("snap-optional-bools"),
		Encrypted:  nil,
	}, "eu-north-1")

	if snapshot.Properties["encrypted"] != nil {
		t.Errorf("snapshot encrypted = %#v, want nil for unknown", snapshot.Properties["encrypted"])
	}
}

func TestAWSCollectorDiscoverEBSFailureIsolationAndPartialResults(t *testing.T) {
	next := "page-2"

	t.Run("snapshot failure does not block volumes", func(t *testing.T) {
		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{
				"": {
					Volumes: []ec2types.Volume{
						{VolumeId: aws.String("vol-success")},
					},
				},
			},
			snapshotPages: map[string]*ec2.DescribeSnapshotsOutput{},
			volumeErrors:  map[string]error{},
			snapshotErrors: map[string]error{
				"": &smithy.GenericAPIError{Code: "AccessDenied", Message: "snapshot access denied"},
			},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		if len(inventory.Resources) != 1 || inventory.Resources[0].ID != "vol-success" {
			t.Fatalf("resources = %#v, want successfully collected vol-success", inventory.Resources)
		}

		volumeCoverage, found := findAWSCoverage(inventory, "ec2_volumes")
		if !found || volumeCoverage.Status != CoverageCompleted || volumeCoverage.ResourceCount != 1 {
			t.Errorf("volume coverage = %#v, want completed with count 1", volumeCoverage)
		}

		snapshotCoverage, found := findAWSCoverage(inventory, "ec2_snapshots")
		if !found || snapshotCoverage.Status != CoveragePermissionDenied {
			t.Errorf("snapshot coverage = %#v, want permission_denied", snapshotCoverage)
		}

		if ebsMock.volumeCalls != 1 || ebsMock.snapshotCalls != 1 {
			t.Errorf("calls = volumes:%d snapshots:%d, want 1 each",
				ebsMock.volumeCalls, ebsMock.snapshotCalls)
		}
	})

	t.Run("later volume page failure preserves first page and snapshots complete", func(t *testing.T) {
		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{
				"": {
					Volumes:   []ec2types.Volume{{VolumeId: aws.String("vol-first-page")}},
					NextToken: &next,
				},
			},
			snapshotPages: map[string]*ec2.DescribeSnapshotsOutput{
				"": {
					Snapshots: []ec2types.Snapshot{
						{SnapshotId: aws.String("snap-independent")},
					},
				},
			},
			volumeErrors: map[string]error{
				"page-2": errors.New("volume page failed"),
			},
			snapshotErrors: map[string]error{},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		resourceIDs := make(map[string]bool)
		for _, resource := range inventory.Resources {
			resourceIDs[resource.ID] = true
		}
		if !resourceIDs["vol-first-page"] || !resourceIDs["snap-independent"] {
			t.Errorf("resources = %#v, want first-page volume and independent snapshot", resourceIDs)
		}

		volumeCoverage, found := findAWSCoverage(inventory, "ec2_volumes")
		if !found || volumeCoverage.Status != CoveragePartial || volumeCoverage.ResourceCount != 1 {
			t.Errorf("volume coverage = %#v, want partial with count 1", volumeCoverage)
		}

		snapshotCoverage, found := findAWSCoverage(inventory, "ec2_snapshots")
		if !found || snapshotCoverage.Status != CoverageCompleted || snapshotCoverage.ResourceCount != 1 {
			t.Errorf("snapshot coverage = %#v, want completed with count 1", snapshotCoverage)
		}

		if ebsMock.volumeCalls != 2 || ebsMock.snapshotCalls != 1 {
			t.Errorf("calls = volumes:%d snapshots:%d, want 2/1",
				ebsMock.volumeCalls, ebsMock.snapshotCalls)
		}
	})
}

func TestAWSCollectorDiscoverEBSNilResponsesAndRepeatedTokens(t *testing.T) {
	t.Run("nil volume response does not block snapshots", func(t *testing.T) {
		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{
				"": nil,
			},
			snapshotPages: map[string]*ec2.DescribeSnapshotsOutput{
				"": {
					Snapshots: []ec2types.Snapshot{
						{SnapshotId: aws.String("snap-after-nil-volume")},
					},
				},
			},
			volumeErrors:   map[string]error{},
			snapshotErrors: map[string]error{},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		if len(inventory.Resources) != 1 || inventory.Resources[0].ID != "snap-after-nil-volume" {
			t.Errorf("resources = %#v, want independently collected snapshot", inventory.Resources)
		}

		volumeCoverage, found := findAWSCoverage(inventory, "ec2_volumes")
		if !found || volumeCoverage.Status != CoverageError {
			t.Errorf("volume coverage = %#v, want error", volumeCoverage)
		}

		snapshotCoverage, found := findAWSCoverage(inventory, "ec2_snapshots")
		if !found || snapshotCoverage.Status != CoverageCompleted || snapshotCoverage.ResourceCount != 1 {
			t.Errorf("snapshot coverage = %#v, want completed with count 1", snapshotCoverage)
		}
	})

	t.Run("nil snapshot response preserves volumes", func(t *testing.T) {
		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{
				"": {
					Volumes: []ec2types.Volume{
						{VolumeId: aws.String("vol-before-nil-snapshot")},
					},
				},
			},
			snapshotPages:  map[string]*ec2.DescribeSnapshotsOutput{"": nil},
			volumeErrors:   map[string]error{},
			snapshotErrors: map[string]error{},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		if len(inventory.Resources) != 1 || inventory.Resources[0].ID != "vol-before-nil-snapshot" {
			t.Errorf("resources = %#v, want independently collected volume", inventory.Resources)
		}

		snapshotCoverage, found := findAWSCoverage(inventory, "ec2_snapshots")
		if !found || snapshotCoverage.Status != CoverageError {
			t.Errorf("snapshot coverage = %#v, want error", snapshotCoverage)
		}
	})

	t.Run("repeated volume token stops with partial coverage", func(t *testing.T) {
		repeated := "repeat"

		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{
				"": {
					Volumes:   []ec2types.Volume{{VolumeId: aws.String("vol-first-page")}},
					NextToken: &repeated,
				},
				"repeat": {
					Volumes:   []ec2types.Volume{{VolumeId: aws.String("vol-second-page")}},
					NextToken: &repeated,
				},
			},
			snapshotPages:  map[string]*ec2.DescribeSnapshotsOutput{"": {}},
			volumeErrors:   map[string]error{},
			snapshotErrors: map[string]error{},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		if ebsMock.volumeCalls != 2 {
			t.Errorf("volume calls = %d, want 2", ebsMock.volumeCalls)
		}

		volumeCoverage, found := findAWSCoverage(inventory, "ec2_volumes")
		if !found || volumeCoverage.Status != CoveragePartial || volumeCoverage.ResourceCount != 2 {
			t.Errorf("volume coverage = %#v, want partial with count 2", volumeCoverage)
		}

		if !strings.Contains(volumeCoverage.Message, "repeated pagination token") {
			t.Errorf("volume coverage message = %q, want repeated-token explanation", volumeCoverage.Message)
		}
	})

	t.Run("repeated snapshot token stops with partial coverage", func(t *testing.T) {
		repeated := "repeat"

		ebsMock := &mockAWSEBS{
			volumePages: map[string]*ec2.DescribeVolumesOutput{"": {}},
			snapshotPages: map[string]*ec2.DescribeSnapshotsOutput{
				"": {
					Snapshots: []ec2types.Snapshot{{SnapshotId: aws.String("snap-first-page")}},
					NextToken: &repeated,
				},
				"repeat": {
					Snapshots: []ec2types.Snapshot{{SnapshotId: aws.String("snap-second-page")}},
					NextToken: &repeated,
				},
			},
			volumeErrors:   map[string]error{},
			snapshotErrors: map[string]error{},
		}

		collector := &AWSCollector{EBSClient: ebsMock}
		inventory := Inventory{Provider: ProviderAWS}
		collector.discoverEBS(context.Background(), &inventory, "eu-north-1")

		if ebsMock.snapshotCalls != 2 {
			t.Errorf("snapshot calls = %d, want 2", ebsMock.snapshotCalls)
		}

		snapshotCoverage, found := findAWSCoverage(inventory, "ec2_snapshots")
		if !found || snapshotCoverage.Status != CoveragePartial || snapshotCoverage.ResourceCount != 2 {
			t.Errorf("snapshot coverage = %#v, want partial with count 2", snapshotCoverage)
		}

		if !strings.Contains(snapshotCoverage.Message, "repeated pagination token") {
			t.Errorf("snapshot coverage message = %q, want repeated-token explanation", snapshotCoverage.Message)
		}
	})
}

func TestAWSCollectorDiscoverEC2NetworkResourcesWithPagination(t *testing.T) {
	next := "page-2"
	stsMock := &mockAWSSTS{
		output: &sts.GetCallerIdentityOutput{
			Account: aws.String("111122223333"),
			Arn:     aws.String("arn:aws:iam::111122223333:user/auditor"),
			UserId:  aws.String("AIDAEXAMPLE"),
		},
	}
	ec2Mock := &mockAWSEC2{
		output: &ec2.DescribeInstancesOutput{},
	}
	networkMock := &mockAWSEC2Network{
		securityGroupPages: map[string]*ec2.DescribeSecurityGroupsOutput{
			"": {
				SecurityGroups: []ec2types.SecurityGroup{{
					GroupId:     aws.String("sg-0123456789abcdef0"),
					GroupName:   aws.String("web"),
					Description: aws.String("Web access"),
					VpcId:       aws.String("vpc-0123456789abcdef0"),
					IpPermissions: []ec2types.IpPermission{{
						IpProtocol: aws.String("tcp"),
						FromPort:   aws.Int32(443),
						ToPort:     aws.Int32(443),
						IpRanges: []ec2types.IpRange{{
							CidrIp: aws.String("0.0.0.0/0"),
						}},
					}},
					IpPermissionsEgress: []ec2types.IpPermission{{
						IpProtocol: aws.String("-1"),
						IpRanges: []ec2types.IpRange{{
							CidrIp: aws.String("0.0.0.0/0"),
						}},
					}},
				}},
				NextToken: &next,
			},
			"page-2": {
				SecurityGroups: []ec2types.SecurityGroup{{
					GroupId:   aws.String("sg-abcdef01234567890"),
					GroupName: aws.String("internal"),
				}},
			},
		},
		routeTablePages: map[string]*ec2.DescribeRouteTablesOutput{
			"": {
				RouteTables: []ec2types.RouteTable{{
					RouteTableId: aws.String("rtb-0123456789abcdef0"),
					VpcId:        aws.String("vpc-0123456789abcdef0"),
					Associations: []ec2types.RouteTableAssociation{{
						RouteTableAssociationId: aws.String("rtbassoc-0123456789"),
						Main:                    aws.Bool(true),
						AssociationState: &ec2types.RouteTableAssociationState{
							State: ec2types.RouteTableAssociationStateCodeAssociated,
						},
					}},
					Routes: []ec2types.Route{{
						DestinationCidrBlock: aws.String("0.0.0.0/0"),
						GatewayId:            aws.String("igw-0123456789abcdef0"),
						State:                ec2types.RouteStateActive,
						Origin:               ec2types.RouteOriginCreateRoute,
					}},
				}},
				NextToken: &next,
			},
			"page-2": {
				RouteTables: []ec2types.RouteTable{{
					RouteTableId: aws.String("rtb-abcdef01234567890"),
					VpcId:        aws.String("vpc-0123456789abcdef0"),
				}},
			},
		},
		subnetPages: map[string]*ec2.DescribeSubnetsOutput{
			"": {
				Subnets: []ec2types.Subnet{{
					SubnetId:                aws.String("subnet-0123456789abcdef0"),
					VpcId:                   aws.String("vpc-0123456789abcdef0"),
					CidrBlock:               aws.String("172.31.1.0/24"),
					AvailabilityZone:        aws.String("eu-north-1a"),
					AvailabilityZoneId:      aws.String("eun1-az1"),
					State:                   ec2types.SubnetStateAvailable,
					MapPublicIpOnLaunch:     aws.Bool(true),
					DefaultForAz:            aws.Bool(false),
					OwnerId:                 aws.String("111122223333"),
					AvailableIpAddressCount: aws.Int32(240),
					Ipv6CidrBlockAssociationSet: []ec2types.SubnetIpv6CidrBlockAssociation{{
						Ipv6CidrBlock: aws.String("2001:db8:1::/64"),
						Ipv6CidrBlockState: &ec2types.SubnetCidrBlockState{
							State: ec2types.SubnetCidrBlockStateCodeAssociated,
						},
					}},
				}},
				NextToken: &next,
			},
			"page-2": {
				Subnets: []ec2types.Subnet{{
					SubnetId:  aws.String("subnet-abcdef01234567890"),
					VpcId:     aws.String("vpc-0123456789abcdef0"),
					CidrBlock: aws.String("172.31.2.0/24"),
					State:     ec2types.SubnetStateAvailable,
				}},
			},
		},
		networkACLPages: map[string]*ec2.DescribeNetworkAclsOutput{
			"": {
				NetworkAcls: []ec2types.NetworkAcl{{
					NetworkAclId: aws.String("acl-0123456789abcdef0"),
					VpcId:        aws.String("vpc-0123456789abcdef0"),
					IsDefault:    aws.Bool(true),
					Associations: []ec2types.NetworkAclAssociation{{
						NetworkAclAssociationId: aws.String("aclassoc-0123456789"),
						SubnetId:                aws.String("subnet-0123456789abcdef0"),
					}},
					Entries: []ec2types.NetworkAclEntry{{
						RuleNumber: aws.Int32(100),
						Protocol:   aws.String("6"),
						RuleAction: ec2types.RuleActionAllow,
						Egress:     aws.Bool(false),
						CidrBlock:  aws.String("0.0.0.0/0"),
						PortRange: &ec2types.PortRange{
							From: aws.Int32(22),
							To:   aws.Int32(22),
						},
					}},
				}},
				NextToken: &next,
			},
			"page-2": {
				NetworkAcls: []ec2types.NetworkAcl{{
					NetworkAclId: aws.String("acl-abcdef01234567890"),
					VpcId:        aws.String("vpc-0123456789abcdef0"),
				}},
			},
		},
	}

	collector := &AWSCollector{
		STSClient:        stsMock,
		EC2Client:        ec2Mock,
		EC2NetworkClient: networkMock,
		Region:           "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	resources := make(map[string]Resource)
	for _, resource := range inventory.Resources {
		resources[resource.ID] = resource
	}

	expected := map[string]string{
		"sg-0123456789abcdef0":     "aws.ec2.security_group",
		"sg-abcdef01234567890":     "aws.ec2.security_group",
		"rtb-0123456789abcdef0":    "aws.ec2.route_table",
		"rtb-abcdef01234567890":    "aws.ec2.route_table",
		"acl-0123456789abcdef0":    "aws.ec2.network_acl",
		"acl-abcdef01234567890":    "aws.ec2.network_acl",
		"subnet-0123456789abcdef0": "aws.ec2.subnet",
		"subnet-abcdef01234567890": "aws.ec2.subnet",
	}
	for id, resourceType := range expected {
		resource, found := resources[id]
		if !found {
			t.Errorf("resource %q not discovered", id)
			continue
		}
		if resource.Type != resourceType {
			t.Errorf("%s type = %q, want %q", id, resource.Type, resourceType)
		}
		if resource.Region != "eu-north-1" {
			t.Errorf("%s region = %q, want eu-north-1", id, resource.Region)
		}
		if resource.Provider != ProviderAWS {
			t.Errorf("%s provider = %q, want aws", id, resource.Provider)
		}
	}

	group := resources["sg-0123456789abcdef0"]
	ingress, ok := group.Properties["ingress_rules"].([]map[string]any)
	if !ok || len(ingress) != 1 {
		t.Fatalf("security group ingress rules = %#v, want one normalized rule", group.Properties["ingress_rules"])
	}
	if ingress[0]["protocol"] != "tcp" || ingress[0]["from_port"] != int32(443) {
		t.Errorf("security group ingress rule = %#v, want TCP 443", ingress[0])
	}
	if got := ingress[0]["ipv4_ranges"].([]string); len(got) != 1 || got[0] != "0.0.0.0/0" {
		t.Errorf("security group IPv4 ranges = %#v", got)
	}
	if egress, ok := group.Properties["egress_rules"].([]map[string]any); !ok || len(egress) != 1 {
		t.Errorf("security group egress rules = %#v, want one rule", group.Properties["egress_rules"])
	}

	routeTable := resources["rtb-0123456789abcdef0"]
	associations, ok := routeTable.Properties["associations"].([]map[string]any)
	if !ok || len(associations) != 1 || associations[0]["main"] != true {
		t.Errorf("route table associations = %#v, want main association", routeTable.Properties["associations"])
	}
	routes, ok := routeTable.Properties["routes"].([]map[string]any)
	if !ok || len(routes) != 1 || routes[0]["gateway_id"] != "igw-0123456789abcdef0" {
		t.Errorf("route table routes = %#v, want default route to internet gateway", routeTable.Properties["routes"])
	}

	acl := resources["acl-0123456789abcdef0"]
	aclAssociations, ok := acl.Properties["associations"].([]map[string]string)
	if !ok || len(aclAssociations) != 1 || aclAssociations[0]["subnet_id"] != "subnet-0123456789abcdef0" {
		t.Errorf("network ACL associations = %#v", acl.Properties["associations"])
	}
	entries, ok := acl.Properties["entries"].([]map[string]any)
	if !ok || len(entries) != 1 || entries[0]["rule_number"] != int32(100) {
		t.Errorf("network ACL entries = %#v, want rule 100", acl.Properties["entries"])
	}

	subnet := resources["subnet-0123456789abcdef0"]
	if subnet.Properties["cidr_block"] != "172.31.1.0/24" ||
		subnet.Properties["map_public_ip_on_launch"] != true ||
		subnet.Properties["availability_zone"] != "eu-north-1a" {
		t.Errorf("subnet properties = %#v", subnet.Properties)
	}
	ipv6, ok := subnet.Properties["ipv6_cidr_block_associations"].([]map[string]string)
	if !ok || len(ipv6) != 1 ||
		ipv6[0]["ipv6_cidr_block"] != "2001:db8:1::/64" ||
		ipv6[0]["state"] != "associated" {
		t.Errorf("subnet IPv6 associations = %#v", subnet.Properties["ipv6_cidr_block_associations"])
	}

	for _, category := range []string{"ec2_security_groups", "ec2_route_tables", "ec2_network_acls", "ec2_subnets"} {
		coverage, found := findAWSCoverage(inventory, category)
		if !found {
			t.Errorf("%s coverage not found", category)
			continue
		}
		if coverage.Status != CoverageCompleted || coverage.ResourceCount != 2 {
			t.Errorf("%s coverage = status %q, count %d; want completed, 2", category, coverage.Status, coverage.ResourceCount)
		}
		if coverage.StartedAt.IsZero() || coverage.CompletedAt.IsZero() {
			t.Errorf("%s coverage timestamps are missing", category)
		}
	}

	for name, tokens := range map[string][]string{
		"security groups": networkMock.securityGroupTokens,
		"route tables":    networkMock.routeTableTokens,
		"network ACLs":    networkMock.networkACLTokens,
		"subnets":         networkMock.subnetTokens,
	} {
		if len(tokens) != 2 || tokens[0] != "" || tokens[1] != "page-2" {
			t.Errorf("%s pagination tokens = %#v, want [empty, page-2]", name, tokens)
		}
	}
}

func TestAWSCollectorDiscoverEC2NetworkPreservesPartialResultsAndContinues(t *testing.T) {
	next := "page-2"
	apiErr := &smithy.GenericAPIError{
		Code:    "AccessDenied",
		Message: "not authorized to describe security groups",
	}

	networkMock := &mockAWSEC2Network{
		securityGroupPages: map[string]*ec2.DescribeSecurityGroupsOutput{
			"": {
				SecurityGroups: []ec2types.SecurityGroup{{
					GroupId:   aws.String("sg-partial"),
					GroupName: aws.String("partial-group"),
				}},
				NextToken: &next,
			},
		},
		securityGroupErrors: map[string]error{
			"page-2": apiErr,
		},
		routeTablePages: map[string]*ec2.DescribeRouteTablesOutput{
			"": {
				RouteTables: []ec2types.RouteTable{{
					RouteTableId: aws.String("rtb-complete"),
				}},
			},
		},
		networkACLPages: map[string]*ec2.DescribeNetworkAclsOutput{
			"": {
				NetworkAcls: []ec2types.NetworkAcl{{
					NetworkAclId: aws.String("acl-complete"),
				}},
			},
		},
	}

	collector := &AWSCollector{
		STSClient: &mockAWSSTS{
			output: &sts.GetCallerIdentityOutput{
				Account: aws.String("111122223333"),
				Arn:     aws.String("arn:aws:iam::111122223333:user/auditor"),
				UserId:  aws.String("AIDAEXAMPLE"),
			},
		},
		EC2Client: &mockAWSEC2{
			output: &ec2.DescribeInstancesOutput{},
		},
		EC2NetworkClient: networkMock,
		Region:           "eu-north-1",
	}

	inventory, err := collector.Discover(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Discover() returned unexpected error: %v", err)
	}

	found := make(map[string]bool)
	for _, resource := range inventory.Resources {
		found[resource.ID] = true
	}
	for _, id := range []string{"sg-partial", "rtb-complete", "acl-complete"} {
		if !found[id] {
			t.Errorf("resource %q missing; successful or partial results must be preserved", id)
		}
	}

	cases := []struct {
		category string
		status   CoverageStatus
		count    int64
	}{
		{"ec2_security_groups", CoveragePartial, 1},
		{"ec2_route_tables", CoverageCompleted, 1},
		{"ec2_network_acls", CoverageCompleted, 1},
		{"ec2_subnets", CoverageError, 0},
	}

	for _, tc := range cases {
		coverage, ok := findAWSCoverage(inventory, tc.category)
		if !ok {
			t.Errorf("%s coverage missing", tc.category)
			continue
		}
		if coverage.Status != tc.status {
			t.Errorf("%s status = %q, want %q", tc.category, coverage.Status, tc.status)
		}
		if coverage.ResourceCount != tc.count {
			t.Errorf("%s resource count = %d, want %d", tc.category, coverage.ResourceCount, tc.count)
		}
		if tc.category == "ec2_security_groups" && !strings.Contains(coverage.Message, apiErr.Error()) {
			t.Errorf("security group coverage message = %q, want API error", coverage.Message)
		}
	}

	if networkMock.securityGroupCalls != 2 {
		t.Errorf("security group API calls = %d, want 2", networkMock.securityGroupCalls)
	}
	if networkMock.routeTableCalls != 1 {
		t.Errorf("route table API calls = %d, want 1 despite security group failure", networkMock.routeTableCalls)
	}
	if networkMock.networkACLCalls != 1 {
		t.Errorf("network ACL API calls = %d, want 1 despite security group failure", networkMock.networkACLCalls)
	}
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

	if len(inventory.Coverage) != 17 {
		t.Fatalf("coverage entries = %d, want 17", len(inventory.Coverage))
	}
	for _, category := range []string{
		"organizations_metadata",
		"organization_accounts",
		"ec2_security_groups",
		"ec2_route_tables",
		"ec2_network_acls",
		"ec2_subnets",
		"ec2_volumes",
		"ec2_snapshots",
		"s3_buckets",
		"s3_public_access_block",
		"s3_bucket_policy_status",
		"s3_encryption",
		"s3_versioning",
		"s3_logging",
		"s3_ownership_controls",
	} {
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

func TestAWSCollectorDiscoverEC2NetworkEmptyAndNilResponses(t *testing.T) {
	tests := []struct {
		name           string
		securityGroups *ec2.DescribeSecurityGroupsOutput
		routeTables    *ec2.DescribeRouteTablesOutput
		networkACLs    *ec2.DescribeNetworkAclsOutput
		subnets        *ec2.DescribeSubnetsOutput
		wantStatus     CoverageStatus
	}{
		{
			name:           "empty successful responses",
			securityGroups: &ec2.DescribeSecurityGroupsOutput{},
			routeTables:    &ec2.DescribeRouteTablesOutput{},
			networkACLs:    &ec2.DescribeNetworkAclsOutput{},
			subnets:        &ec2.DescribeSubnetsOutput{},
			wantStatus:     CoverageNoData,
		},
		{
			name:       "nil responses",
			wantStatus: CoverageError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			networkMock := &mockAWSEC2Network{
				securityGroupPages: map[string]*ec2.DescribeSecurityGroupsOutput{
					"": tt.securityGroups,
				},
				routeTablePages: map[string]*ec2.DescribeRouteTablesOutput{
					"": tt.routeTables,
				},
				networkACLPages: map[string]*ec2.DescribeNetworkAclsOutput{
					"": tt.networkACLs,
				},
				subnetPages: map[string]*ec2.DescribeSubnetsOutput{
					"": tt.subnets,
				},
			}

			inventory := Inventory{}
			collector := &AWSCollector{EC2NetworkClient: networkMock}

			collector.discoverEC2Network(context.Background(), &inventory, "eu-north-1")

			for _, category := range []string{
				"ec2_security_groups",
				"ec2_route_tables",
				"ec2_network_acls",
				"ec2_subnets",
			} {
				coverage, found := findAWSCoverage(inventory, category)
				if !found {
					t.Errorf("coverage %q not recorded", category)
					continue
				}
				if coverage.Status != tt.wantStatus {
					t.Errorf(
						"%s status = %q, want %q (message: %s)",
						category, coverage.Status, tt.wantStatus, coverage.Message,
					)
				}
				if coverage.ResourceCount != 0 {
					t.Errorf("%s resource count = %d, want 0",
						category, coverage.ResourceCount)
				}
			}
		})
	}
}
