package cloud

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// AWSSTSAPI defines the STS operations required by the AWS collector.
type AWSSTSAPI interface {
	GetCallerIdentity(
		ctx context.Context,
		params *sts.GetCallerIdentityInput,
		optFns ...func(*sts.Options),
	) (*sts.GetCallerIdentityOutput, error)
}

// AWSEC2API defines the EC2 operations required by the AWS collector.
type AWSEC2API interface {
	DescribeInstances(
		ctx context.Context,
		params *ec2.DescribeInstancesInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeInstancesOutput, error)
}

// AWSEC2NetworkAPI provides optional EC2 network configuration discovery.
// It is kept separate from AWSEC2API so existing EC2 test doubles remain compatible.
type AWSEC2NetworkAPI interface {
	DescribeSecurityGroups(
		ctx context.Context,
		params *ec2.DescribeSecurityGroupsInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeSecurityGroupsOutput, error)

	DescribeRouteTables(
		ctx context.Context,
		params *ec2.DescribeRouteTablesInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeRouteTablesOutput, error)

	DescribeNetworkAcls(
		ctx context.Context,
		params *ec2.DescribeNetworkAclsInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeNetworkAclsOutput, error)

	DescribeSubnets(
		ctx context.Context,
		params *ec2.DescribeSubnetsInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeSubnetsOutput, error)
}

// AWSEBSAPI provides optional EBS volume and snapshot discovery.
type AWSEBSAPI interface {
	DescribeVolumes(
		ctx context.Context,
		params *ec2.DescribeVolumesInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeVolumesOutput, error)

	DescribeSnapshots(
		ctx context.Context,
		params *ec2.DescribeSnapshotsInput,
		optFns ...func(*ec2.Options),
	) (*ec2.DescribeSnapshotsOutput, error)
}

// AWSOrganizationsAPI defines the Organizations operations required by the AWS collector.
type AWSOrganizationsAPI interface {
	DescribeOrganization(
		ctx context.Context,
		params *organizations.DescribeOrganizationInput,
		optFns ...func(*organizations.Options),
	) (*organizations.DescribeOrganizationOutput, error)
	ListAccounts(
		ctx context.Context,
		params *organizations.ListAccountsInput,
		optFns ...func(*organizations.Options),
	) (*organizations.ListAccountsOutput, error)
}

// AWSCollector discovers AWS account, Organizations, and EC2 resources.
type AWSCollector struct {
	STSClient           AWSSTSAPI
	EC2Client           AWSEC2API
	EC2NetworkClient    AWSEC2NetworkAPI
	EBSClient           AWSEBSAPI
	OrganizationsClient AWSOrganizationsAPI
	Region              string
}

// NewAWSCollector creates an AWS collector using the default credential chain.
func NewAWSCollector(
	ctx context.Context,
	region string,
) (*AWSCollector, error) {
	region = strings.TrimSpace(region)

	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}

	if region != "" {
		cfg.Region = region
	}

	if cfg.Region == "" {
		return nil, fmt.Errorf(
			"AWS region is required; configure AWS_REGION or provide a region",
		)
	}

	ec2Client := ec2.NewFromConfig(cfg)

	return &AWSCollector{
		STSClient:           sts.NewFromConfig(cfg),
		EC2Client:           ec2Client,
		EC2NetworkClient:    ec2Client,
		EBSClient:           ec2Client,
		OrganizationsClient: organizations.NewFromConfig(cfg),
		Region:              cfg.Region,
	}, nil
}

// Discover collects AWS account identity and EC2 instance inventory.
func (c *AWSCollector) Discover(
	ctx context.Context,
	config Config,
) (Inventory, error) {
	inv := Inventory{
		Provider:  ProviderAWS,
		Resources: []Resource{},
		Coverage:  []Coverage{},
	}

	if c == nil || c.STSClient == nil || c.EC2Client == nil {
		return inv, fmt.Errorf("AWS collector clients are not configured")
	}

	region := strings.TrimSpace(c.Region)
	if region == "" {
		return inv, fmt.Errorf("AWS region is not configured")
	}

	if config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, config.Timeout)
		defer cancel()
	}

	identityStarted := time.Now().UTC()
	identity, err := c.STSClient.GetCallerIdentity(
		ctx,
		&sts.GetCallerIdentityInput{},
	)
	identityCompleted := time.Now().UTC()
	if err != nil {
		inv.Coverage = append(inv.Coverage, Coverage{
			Provider:      ProviderAWS,
			Category:      "account_identity",
			Status:        classifyAWSError(err),
			ResourceCount: 0,
			Message:       err.Error(),
			StartedAt:     identityStarted,
			CompletedAt:   identityCompleted,
			DurationMs:    identityCompleted.Sub(identityStarted).Milliseconds(),
		})
		return inv, fmt.Errorf("get AWS account identity: %w", err)
	}

	accountID := ""
	if identity != nil && identity.Account != nil {
		accountID = strings.TrimSpace(*identity.Account)
	}
	if accountID == "" {
		identityErr := fmt.Errorf("AWS account identity response did not include an account ID")
		inv.Coverage = append(inv.Coverage, Coverage{
			Provider:      ProviderAWS,
			Category:      "account_identity",
			Status:        CoverageError,
			ResourceCount: 0,
			Message:       identityErr.Error(),
			StartedAt:     identityStarted,
			CompletedAt:   identityCompleted,
			DurationMs:    identityCompleted.Sub(identityStarted).Milliseconds(),
		})
		return inv, fmt.Errorf("get AWS account identity: %w", identityErr)
	}
	inv.AccountID = accountID

	inv.Coverage = append(inv.Coverage, Coverage{
		Provider:      ProviderAWS,
		Category:      "account_identity",
		Status:        CoverageCompleted,
		ResourceCount: 1,
		StartedAt:     identityStarted,
		CompletedAt:   identityCompleted,
		DurationMs:    identityCompleted.Sub(identityStarted).Milliseconds(),
	})

	started := time.Now().UTC()

	var nextToken *string

	for {
		output, err := c.EC2Client.DescribeInstances(
			ctx,
			&ec2.DescribeInstancesInput{
				NextToken: nextToken,
			},
		)
		if err != nil {
			completed := time.Now().UTC()

			coverage := Coverage{
				Provider:      ProviderAWS,
				Category:      "ec2_instances",
				Status:        classifyAWSError(err),
				ResourceCount: int64(len(inv.Resources)),
				Message:       err.Error(),
				StartedAt:     started,
				CompletedAt:   completed,
				DurationMs:    completed.Sub(started).Milliseconds(),
			}
			inv.Coverage = append(inv.Coverage, coverage)

			return inv, fmt.Errorf("describe AWS EC2 instances: %w", err)
		}

		for _, reservation := range output.Reservations {
			for _, instance := range reservation.Instances {
				resource := awsInstanceResource(instance, region)
				inv.Resources = append(inv.Resources, resource)
			}
		}

		nextToken = output.NextToken
		if nextToken == nil || strings.TrimSpace(*nextToken) == "" {
			break
		}
	}

	completed := time.Now().UTC()

	status := CoverageCompleted
	if len(inv.Resources) == 0 {
		status = CoverageNoData
	}

	inv.Coverage = append(inv.Coverage, Coverage{
		Provider:      ProviderAWS,
		Category:      "ec2_instances",
		Status:        status,
		ResourceCount: int64(len(inv.Resources)),
		StartedAt:     started,
		CompletedAt:   completed,
		DurationMs:    completed.Sub(started).Milliseconds(),
	})

	// Network configuration is optional and independently covered. Preserve
	// successful EC2 instance discovery when a network API is unavailable.
	c.discoverEC2Network(ctx, &inv, region)
	c.discoverEBS(ctx, &inv, region)

	// Organizations is optional for single-account discovery.
	c.discoverOrganizations(ctx, &inv)

	return inv, nil
}

// discoverEC2Network collects security groups, route tables, and network ACLs.
// Each API has independent coverage so one permission failure does not hide
// successful results from the other network APIs.
func (c *AWSCollector) discoverEC2Network(ctx context.Context, inv *Inventory, region string) {
	if c.EC2NetworkClient == nil {
		now := time.Now().UTC()
		message := "EC2 network client is not configured; network configuration discovery was not performed"
		for _, category := range []string{"ec2_security_groups", "ec2_route_tables", "ec2_network_acls", "ec2_subnets"} {
			inv.Coverage = append(inv.Coverage, Coverage{
				Provider: ProviderAWS, Category: category, Status: CoverageNotConfigured,
				Message: message, StartedAt: now, CompletedAt: now,
			})
		}
		return
	}

	c.discoverEC2SecurityGroups(ctx, inv, region)
	c.discoverEC2RouteTables(ctx, inv, region)
	c.discoverEC2NetworkACLs(ctx, inv, region)
	c.discoverEC2Subnets(ctx, inv, region)
}

func awsNetworkCoverage(
	inv *Inventory,
	category string,
	started time.Time,
	count int64,
	err error,
	repeatedToken bool,
) {
	completed := time.Now().UTC()
	status := CoverageCompleted
	message := ""

	switch {
	case repeatedToken:
		status = CoveragePartial
		message = "AWS returned a repeated pagination token; collection stopped to prevent an infinite loop"
	case err != nil:
		status = classifyAWSError(err)
		message = err.Error()
		if errors.Is(err, context.Canceled) {
			status = CoveragePartial
			message = "Collection was canceled before completion: " + err.Error()
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = CoveragePartial
			message = "Collection stopped because the scan deadline expired: " + err.Error()
		} else if count > 0 {
			status = CoveragePartial
		}
	case count == 0:
		status = CoverageNoData
	}

	inv.Coverage = append(inv.Coverage, Coverage{
		Provider: ProviderAWS, Category: category, Status: status,
		ResourceCount: count, Message: message,
		StartedAt: started, CompletedAt: completed,
		DurationMs: completed.Sub(started).Milliseconds(),
	})
}

func (c *AWSCollector) discoverEC2SecurityGroups(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_security_groups"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EC2NetworkClient.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{NextToken: token})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count, fmt.Errorf("DescribeSecurityGroups returned an empty response"), false)
			return
		}

		for _, group := range page.SecurityGroups {
			id := aws.ToString(group.GroupId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsSecurityGroupResource(group, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}
	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func awsSecurityGroupResource(group types.SecurityGroup, region string) Resource {
	normalizePermissions := func(permissions []types.IpPermission) []map[string]any {
		result := make([]map[string]any, 0, len(permissions))
		for _, permission := range permissions {
			ipv4 := make([]string, 0, len(permission.IpRanges))
			for _, item := range permission.IpRanges {
				ipv4 = append(ipv4, aws.ToString(item.CidrIp))
			}
			ipv6 := make([]string, 0, len(permission.Ipv6Ranges))
			for _, item := range permission.Ipv6Ranges {
				ipv6 = append(ipv6, aws.ToString(item.CidrIpv6))
			}
			prefixLists := make([]string, 0, len(permission.PrefixListIds))
			for _, item := range permission.PrefixListIds {
				prefixLists = append(prefixLists, aws.ToString(item.PrefixListId))
			}
			groupPairs := make([]map[string]string, 0, len(permission.UserIdGroupPairs))
			for _, item := range permission.UserIdGroupPairs {
				groupPairs = append(groupPairs, map[string]string{
					"group_id":   aws.ToString(item.GroupId),
					"group_name": aws.ToString(item.GroupName),
					"user_id":    aws.ToString(item.UserId),
					"vpc_id":     aws.ToString(item.VpcId),
				})
			}
			entry := map[string]any{
				"protocol":                   aws.ToString(permission.IpProtocol),
				"ipv4_ranges":                ipv4,
				"ipv6_ranges":                ipv6,
				"prefix_list_ids":            prefixLists,
				"referenced_security_groups": groupPairs,
			}
			if permission.FromPort != nil {
				entry["from_port"] = *permission.FromPort
			}
			if permission.ToPort != nil {
				entry["to_port"] = *permission.ToPort
			}
			result = append(result, entry)
		}
		return result
	}

	labels := map[string]string{}
	if name := aws.ToString(group.GroupName); name != "" {
		labels["name"] = name
	}
	return Resource{
		ID: aws.ToString(group.GroupId), Name: aws.ToString(group.GroupName),
		Type: "aws.ec2.security_group", Provider: ProviderAWS, Region: region, Labels: labels,
		Properties: map[string]any{
			"group_id":      aws.ToString(group.GroupId),
			"group_name":    aws.ToString(group.GroupName),
			"description":   aws.ToString(group.Description),
			"owner_id":      aws.ToString(group.OwnerId),
			"vpc_id":        aws.ToString(group.VpcId),
			"ingress_rules": normalizePermissions(group.IpPermissions),
			"egress_rules":  normalizePermissions(group.IpPermissionsEgress),
		},
	}
}

func (c *AWSCollector) discoverEC2RouteTables(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_route_tables"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EC2NetworkClient.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{NextToken: token})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count, fmt.Errorf("DescribeRouteTables returned an empty response"), false)
			return
		}

		for _, table := range page.RouteTables {
			id := aws.ToString(table.RouteTableId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsRouteTableResource(table, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}
	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func awsRouteTableResource(table types.RouteTable, region string) Resource {
	associations := make([]map[string]any, 0, len(table.Associations))
	for _, association := range table.Associations {
		state := ""
		if association.AssociationState != nil {
			state = string(association.AssociationState.State)
		}
		associations = append(associations, map[string]any{
			"association_id": aws.ToString(association.RouteTableAssociationId),
			"subnet_id":      aws.ToString(association.SubnetId),
			"gateway_id":     aws.ToString(association.GatewayId),
			"main":           aws.ToBool(association.Main),
			"state":          state,
		})
	}

	routes := make([]map[string]any, 0, len(table.Routes))
	for _, route := range table.Routes {
		routes = append(routes, map[string]any{
			"destination_cidr":                aws.ToString(route.DestinationCidrBlock),
			"destination_ipv6_cidr":           aws.ToString(route.DestinationIpv6CidrBlock),
			"destination_prefix_list_id":      aws.ToString(route.DestinationPrefixListId),
			"gateway_id":                      aws.ToString(route.GatewayId),
			"nat_gateway_id":                  aws.ToString(route.NatGatewayId),
			"instance_id":                     aws.ToString(route.InstanceId),
			"network_interface_id":            aws.ToString(route.NetworkInterfaceId),
			"transit_gateway_id":              aws.ToString(route.TransitGatewayId),
			"vpc_peering_connection_id":       aws.ToString(route.VpcPeeringConnectionId),
			"egress_only_internet_gateway_id": aws.ToString(route.EgressOnlyInternetGatewayId),
			"carrier_gateway_id":              aws.ToString(route.CarrierGatewayId),
			"local_gateway_id":                aws.ToString(route.LocalGatewayId),
			"core_network_arn":                aws.ToString(route.CoreNetworkArn),
			"ip_address":                      aws.ToString(route.IpAddress),
			"state":                           string(route.State),
			"origin":                          string(route.Origin),
		})
	}

	return Resource{
		ID: aws.ToString(table.RouteTableId), Name: aws.ToString(table.RouteTableId),
		Type: "aws.ec2.route_table", Provider: ProviderAWS, Region: region,
		Properties: map[string]any{
			"route_table_id": aws.ToString(table.RouteTableId),
			"vpc_id":         aws.ToString(table.VpcId),
			"owner_id":       aws.ToString(table.OwnerId),
			"associations":   associations,
			"routes":         routes,
		},
	}
}

func (c *AWSCollector) discoverEC2NetworkACLs(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_network_acls"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EC2NetworkClient.DescribeNetworkAcls(ctx, &ec2.DescribeNetworkAclsInput{NextToken: token})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count, fmt.Errorf("DescribeNetworkAcls returned an empty response"), false)
			return
		}

		for _, acl := range page.NetworkAcls {
			id := aws.ToString(acl.NetworkAclId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsNetworkACLResource(acl, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}
	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func (c *AWSCollector) discoverEC2Subnets(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_subnets"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EC2NetworkClient.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{NextToken: token})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count, fmt.Errorf("DescribeSubnets returned an empty response"), false)
			return
		}

		for _, subnet := range page.Subnets {
			id := aws.ToString(subnet.SubnetId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsSubnetResource(subnet, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}

	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func awsSubnetResource(subnet types.Subnet, region string) Resource {
	ipv6Associations := make([]map[string]string, 0, len(subnet.Ipv6CidrBlockAssociationSet))
	for _, association := range subnet.Ipv6CidrBlockAssociationSet {
		state := ""
		if association.Ipv6CidrBlockState != nil {
			state = string(association.Ipv6CidrBlockState.State)
		}
		ipv6Associations = append(ipv6Associations, map[string]string{
			"ipv6_cidr_block": aws.ToString(association.Ipv6CidrBlock),
			"state":           state,
		})
	}

	return Resource{
		ID: aws.ToString(subnet.SubnetId), Name: aws.ToString(subnet.SubnetId),
		Type: "aws.ec2.subnet", Provider: ProviderAWS, Region: region,
		Properties: map[string]any{
			"subnet_id":                    aws.ToString(subnet.SubnetId),
			"vpc_id":                       aws.ToString(subnet.VpcId),
			"cidr_block":                   aws.ToString(subnet.CidrBlock),
			"ipv6_cidr_block_associations": ipv6Associations,
			"availability_zone":            aws.ToString(subnet.AvailabilityZone),
			"availability_zone_id":         aws.ToString(subnet.AvailabilityZoneId),
			"state":                        string(subnet.State),
			"map_public_ip_on_launch":      aws.ToBool(subnet.MapPublicIpOnLaunch),
			"default_for_az":               aws.ToBool(subnet.DefaultForAz),
			"owner_id":                     aws.ToString(subnet.OwnerId),
			"available_ip_address_count":   aws.ToInt32(subnet.AvailableIpAddressCount),
		},
	}
}

func awsNetworkACLResource(acl types.NetworkAcl, region string) Resource {
	associations := make([]map[string]string, 0, len(acl.Associations))
	for _, association := range acl.Associations {
		associations = append(associations, map[string]string{
			"association_id": aws.ToString(association.NetworkAclAssociationId),
			"subnet_id":      aws.ToString(association.SubnetId),
		})
	}

	entries := make([]map[string]any, 0, len(acl.Entries))
	for _, entry := range acl.Entries {
		item := map[string]any{
			"rule_number": aws.ToInt32(entry.RuleNumber),
			"protocol":    aws.ToString(entry.Protocol),
			"rule_action": string(entry.RuleAction),
			"egress":      aws.ToBool(entry.Egress),
			"ipv4_cidr":   aws.ToString(entry.CidrBlock),
			"ipv6_cidr":   aws.ToString(entry.Ipv6CidrBlock),
		}
		if entry.PortRange != nil {
			item["port_range"] = map[string]int32{
				"from": aws.ToInt32(entry.PortRange.From),
				"to":   aws.ToInt32(entry.PortRange.To),
			}
		}
		if entry.IcmpTypeCode != nil {
			item["icmp_type_code"] = map[string]int32{
				"type": aws.ToInt32(entry.IcmpTypeCode.Type),
				"code": aws.ToInt32(entry.IcmpTypeCode.Code),
			}
		}
		entries = append(entries, item)
	}

	return Resource{
		ID: aws.ToString(acl.NetworkAclId), Name: aws.ToString(acl.NetworkAclId),
		Type: "aws.ec2.network_acl", Provider: ProviderAWS, Region: region,
		Properties: map[string]any{
			"network_acl_id": aws.ToString(acl.NetworkAclId),
			"vpc_id":         aws.ToString(acl.VpcId),
			"owner_id":       aws.ToString(acl.OwnerId),
			"is_default":     aws.ToBool(acl.IsDefault),
			"associations":   associations,
			"entries":        entries,
		},
	}
}

// discoverOrganizations records optional AWS Organizations discovery coverage.
// It deliberately does not return an error: single-account discovery must remain
// usable when Organizations is disabled or inaccessible.
// discoverEBS collects EBS volumes and account-owned snapshots independently.
func (c *AWSCollector) discoverEBS(ctx context.Context, inv *Inventory, region string) {
	if c.EBSClient == nil {
		for _, category := range []string{"ec2_volumes", "ec2_snapshots"} {
			now := time.Now().UTC()
			inv.Coverage = append(inv.Coverage, Coverage{
				Provider: ProviderAWS, Category: category,
				Status:    CoverageNotConfigured,
				Message:   "EBS discovery client is not configured",
				StartedAt: now, CompletedAt: now,
			})
		}
		return
	}

	c.discoverEBSVolumes(ctx, inv, region)
	c.discoverEBSSnapshots(ctx, inv, region)
}

func (c *AWSCollector) discoverEBSVolumes(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_volumes"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EBSClient.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{
			NextToken: token,
		})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count,
				fmt.Errorf("DescribeVolumes returned an empty response"), false)
			return
		}

		for _, volume := range page.Volumes {
			id := aws.ToString(volume.VolumeId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsVolumeResource(volume, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}

	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func (c *AWSCollector) discoverEBSSnapshots(ctx context.Context, inv *Inventory, region string) {
	const category = "ec2_snapshots"
	started := time.Now().UTC()
	var token *string
	seen := make(map[string]struct{})
	var count int64

	for {
		if token != nil && strings.TrimSpace(*token) != "" {
			value := strings.TrimSpace(*token)
			if _, exists := seen[value]; exists {
				awsNetworkCoverage(inv, category, started, count, nil, true)
				return
			}
			seen[value] = struct{}{}
		}

		page, err := c.EBSClient.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{
			OwnerIds:  []string{"self"},
			NextToken: token,
		})
		if err != nil {
			awsNetworkCoverage(inv, category, started, count, err, false)
			return
		}
		if page == nil {
			awsNetworkCoverage(inv, category, started, count,
				fmt.Errorf("DescribeSnapshots returned an empty response"), false)
			return
		}

		for _, snapshot := range page.Snapshots {
			id := aws.ToString(snapshot.SnapshotId)
			if strings.TrimSpace(id) == "" {
				continue
			}
			inv.Resources = append(inv.Resources, awsSnapshotResource(snapshot, region))
			count++
		}

		token = page.NextToken
		if token == nil || strings.TrimSpace(*token) == "" {
			break
		}
	}

	awsNetworkCoverage(inv, category, started, count, nil, false)
}

func awsOptionalBool(value *bool) any {
	if value == nil {
		return nil
	}
	return *value
}

func awsVolumeResource(volume types.Volume, region string) Resource {
	id := aws.ToString(volume.VolumeId)
	labels := make(map[string]string)
	for _, tag := range volume.Tags {
		key := aws.ToString(tag.Key)
		if key != "" {
			labels[key] = aws.ToString(tag.Value)
		}
	}

	attachments := make([]map[string]any, 0, len(volume.Attachments))
	for _, attachment := range volume.Attachments {
		attachTime := ""
		if attachment.AttachTime != nil {
			attachTime = attachment.AttachTime.UTC().Format(time.RFC3339)
		}
		attachments = append(attachments, map[string]any{
			"instance_id":           aws.ToString(attachment.InstanceId),
			"device":                aws.ToString(attachment.Device),
			"state":                 string(attachment.State),
			"attach_time":           attachTime,
			"delete_on_termination": awsOptionalBool(attachment.DeleteOnTermination),
			"volume_id":             aws.ToString(attachment.VolumeId),
			"associated_resource":   aws.ToString(attachment.AssociatedResource),
		})
	}

	createTime := ""
	if volume.CreateTime != nil {
		createTime = volume.CreateTime.UTC().Format(time.RFC3339)
	}

	return Resource{
		ID: id, Name: id, Type: "aws.ec2.volume",
		Provider: ProviderAWS, Region: region, Labels: labels,
		Properties: map[string]any{
			"volume_id":                  aws.ToString(volume.VolumeId),
			"size_gib":                   aws.ToInt32(volume.Size),
			"volume_type":                string(volume.VolumeType),
			"state":                      string(volume.State),
			"encrypted":                  awsOptionalBool(volume.Encrypted),
			"kms_key_id":                 aws.ToString(volume.KmsKeyId),
			"availability_zone":          aws.ToString(volume.AvailabilityZone),
			"availability_zone_id":       aws.ToString(volume.AvailabilityZoneId),
			"create_time":                createTime,
			"iops":                       aws.ToInt32(volume.Iops),
			"throughput_mibps":           aws.ToInt32(volume.Throughput),
			"multi_attach_enabled":       awsOptionalBool(volume.MultiAttachEnabled),
			"owner_id":                   aws.ToString(volume.OwnerId),
			"snapshot_id":                aws.ToString(volume.SnapshotId),
			"source_volume_id":           aws.ToString(volume.SourceVolumeId),
			"volume_arn":                 aws.ToString(volume.VolumeArn),
			"volume_initialization_rate": aws.ToInt32(volume.VolumeInitializationRate),
			"fast_restored":              awsOptionalBool(volume.FastRestored),
			"outpost_arn":                aws.ToString(volume.OutpostArn),
			"attachments":                attachments,
		},
	}
}

func awsSnapshotResource(snapshot types.Snapshot, region string) Resource {
	id := aws.ToString(snapshot.SnapshotId)
	labels := make(map[string]string)
	for _, tag := range snapshot.Tags {
		key := aws.ToString(tag.Key)
		if key != "" {
			labels[key] = aws.ToString(tag.Value)
		}
	}

	startTime := ""
	if snapshot.StartTime != nil {
		startTime = snapshot.StartTime.UTC().Format(time.RFC3339)
	}
	completionTime := ""
	if snapshot.CompletionTime != nil {
		completionTime = snapshot.CompletionTime.UTC().Format(time.RFC3339)
	}
	restoreExpiryTime := ""
	if snapshot.RestoreExpiryTime != nil {
		restoreExpiryTime = snapshot.RestoreExpiryTime.UTC().Format(time.RFC3339)
	}

	associatedKMSKeys := make([]string, 0, len(snapshot.AssociatedKmsKeys))
	for _, key := range snapshot.AssociatedKmsKeys {
		if key.KmsKeyId != nil {
			associatedKMSKeys = append(associatedKMSKeys, aws.ToString(key.KmsKeyId))
		}
	}

	return Resource{
		ID: id, Name: id, Type: "aws.ec2.snapshot",
		Provider: ProviderAWS, Region: region, Labels: labels,
		Properties: map[string]any{
			"snapshot_id":                 aws.ToString(snapshot.SnapshotId),
			"volume_id":                   aws.ToString(snapshot.VolumeId),
			"state":                       string(snapshot.State),
			"state_message":               aws.ToString(snapshot.StateMessage),
			"progress":                    aws.ToString(snapshot.Progress),
			"encrypted":                   awsOptionalBool(snapshot.Encrypted),
			"kms_key_id":                  aws.ToString(snapshot.KmsKeyId),
			"associated_kms_keys":         associatedKMSKeys,
			"data_encryption_key_id":      aws.ToString(snapshot.DataEncryptionKeyId),
			"start_time":                  startTime,
			"completion_time":             completionTime,
			"restore_expiry_time":         restoreExpiryTime,
			"volume_size_gib":             aws.ToInt32(snapshot.VolumeSize),
			"full_snapshot_size_bytes":    aws.ToInt64(snapshot.FullSnapshotSizeInBytes),
			"completion_duration_minutes": aws.ToInt32(snapshot.CompletionDurationMinutes),
			"description":                 aws.ToString(snapshot.Description),
			"owner_id":                    aws.ToString(snapshot.OwnerId),
			"owner_alias":                 aws.ToString(snapshot.OwnerAlias),
			"storage_tier":                string(snapshot.StorageTier),
			"transfer_type":               string(snapshot.TransferType),
			"availability_zone":           aws.ToString(snapshot.AvailabilityZone),
			"outpost_arn":                 aws.ToString(snapshot.OutpostArn),
		},
	}
}

func (c *AWSCollector) discoverOrganizations(ctx context.Context, inv *Inventory) {
	metadataStarted := time.Now().UTC()
	if c.OrganizationsClient == nil {
		completed := time.Now().UTC()
		message := "AWS Organizations client is not configured; organization discovery was not performed"
		inv.Coverage = append(inv.Coverage,
			Coverage{Provider: ProviderAWS, Category: "organizations_metadata", Status: CoverageNotConfigured, Message: message, StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
			Coverage{Provider: ProviderAWS, Category: "organization_accounts", Status: CoverageNotConfigured, Message: message, StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
		)
		return
	}

	output, err := c.OrganizationsClient.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
	metadataCompleted := time.Now().UTC()
	if err != nil {
		status := classifyAWSError(err)
		var apiError smithy.APIError
		if errors.As(err, &apiError) && apiError.ErrorCode() == "AWSOrganizationsNotInUseException" {
			status = CoverageNotConfigured
		}
		inv.Coverage = append(inv.Coverage, Coverage{
			Provider: ProviderAWS, Category: "organizations_metadata", Status: status,
			Message: err.Error(), StartedAt: metadataStarted, CompletedAt: metadataCompleted,
			DurationMs: metadataCompleted.Sub(metadataStarted).Milliseconds(),
		})
		accountsStatus := CoveragePartial
		accountsMessage := "Account enumeration was not attempted because organization metadata could not be resolved"
		if status == CoverageNotConfigured {
			accountsStatus = CoverageNotConfigured
			accountsMessage = "AWS Organizations is not enabled for this account; organization account enumeration is unavailable"
		}
		inv.Coverage = append(inv.Coverage, Coverage{
			Provider: ProviderAWS, Category: "organization_accounts", Status: accountsStatus,
			Message: accountsMessage, StartedAt: metadataStarted, CompletedAt: metadataCompleted,
			DurationMs: metadataCompleted.Sub(metadataStarted).Milliseconds(),
		})
		return
	}

	if output == nil || output.Organization == nil {
		completed := time.Now().UTC()
		message := "DescribeOrganization returned no organization metadata"
		inv.Coverage = append(inv.Coverage,
			Coverage{Provider: ProviderAWS, Category: "organizations_metadata", Status: CoverageError, Message: message, StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
			Coverage{Provider: ProviderAWS, Category: "organization_accounts", Status: CoveragePartial, Message: "Account enumeration was not attempted because organization metadata was empty", StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
		)
		return
	}

	organization := output.Organization
	organizationID := aws.ToString(organization.Id)
	if strings.TrimSpace(organizationID) == "" {
		completed := time.Now().UTC()
		message := "DescribeOrganization returned metadata without an organization ID"
		inv.Coverage = append(inv.Coverage,
			Coverage{Provider: ProviderAWS, Category: "organizations_metadata", Status: CoverageError, Message: message, StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
			Coverage{Provider: ProviderAWS, Category: "organization_accounts", Status: CoveragePartial, Message: "Account enumeration was not attempted because the organization ID was unresolved", StartedAt: metadataStarted, CompletedAt: completed, DurationMs: completed.Sub(metadataStarted).Milliseconds()},
		)
		return
	}

	inv.Resources = append(inv.Resources, Resource{
		ID: organizationID, Name: organizationID, Type: "aws.organizations.organization",
		Provider: ProviderAWS,
		Properties: map[string]any{
			"organization_id":        organizationID,
			"arn":                    aws.ToString(organization.Arn),
			"feature_set":            string(organization.FeatureSet),
			"management_account_id":  aws.ToString(organization.MasterAccountId),
			"management_account_arn": aws.ToString(organization.MasterAccountArn),
		},
	})
	inv.Coverage = append(inv.Coverage, Coverage{
		Provider: ProviderAWS, Category: "organizations_metadata", Status: CoverageCompleted,
		ResourceCount: 1, StartedAt: metadataStarted, CompletedAt: metadataCompleted,
		DurationMs: metadataCompleted.Sub(metadataStarted).Milliseconds(),
	})

	accountsStarted := time.Now().UTC()
	var nextToken *string
	accountCount := int64(0)
	malformedAccounts := int64(0)
	duplicateAccounts := int64(0)
	seenAccountIDs := make(map[string]struct{})

	seenTokens := make(map[string]struct{})
	for {
		if nextToken != nil {
			token := strings.TrimSpace(*nextToken)
			if token != "" {
				if _, exists := seenTokens[token]; exists {
					completed := time.Now().UTC()
					inv.Coverage = append(inv.Coverage, Coverage{
						Provider: ProviderAWS, Category: "organization_accounts",
						Status: CoveragePartial, ResourceCount: accountCount,
						Message:   "ListAccounts returned a repeated pagination token; account enumeration stopped to prevent an infinite loop",
						StartedAt: accountsStarted, CompletedAt: completed,
						DurationMs: completed.Sub(accountsStarted).Milliseconds(),
					})
					return
				}
				seenTokens[token] = struct{}{}
			}
		}
		page, listErr := c.OrganizationsClient.ListAccounts(ctx, &organizations.ListAccountsInput{
			NextToken: nextToken,
		})
		if listErr != nil {
			completed := time.Now().UTC()
			status := classifyAWSError(listErr)
			message := listErr.Error()
			if errors.Is(listErr, context.DeadlineExceeded) {
				status = CoveragePartial
				message = "Organization account enumeration stopped because the scan deadline expired: " + listErr.Error()
			} else if errors.Is(listErr, context.Canceled) {
				status = CoveragePartial
				message = "Organization account enumeration was canceled before completion: " + listErr.Error()
			}
			inv.Coverage = append(inv.Coverage, Coverage{
				Provider: ProviderAWS, Category: "organization_accounts",
				Status: status, ResourceCount: accountCount,
				Message: message, StartedAt: accountsStarted, CompletedAt: completed,
				DurationMs: completed.Sub(accountsStarted).Milliseconds(),
			})
			return
		}
		if page == nil {
			completed := time.Now().UTC()
			inv.Coverage = append(inv.Coverage, Coverage{
				Provider: ProviderAWS, Category: "organization_accounts", Status: CoverageError,
				ResourceCount: accountCount, Message: "ListAccounts returned an empty response",
				StartedAt: accountsStarted, CompletedAt: completed,
				DurationMs: completed.Sub(accountsStarted).Milliseconds(),
			})
			return
		}

		for _, account := range page.Accounts {
			accountID := strings.TrimSpace(aws.ToString(account.Id))
			if accountID == "" {
				malformedAccounts++
				continue
			}
			if _, exists := seenAccountIDs[accountID]; exists {
				duplicateAccounts++
				continue
			}
			seenAccountIDs[accountID] = struct{}{}
			state := string(account.State)
			joinedTimestamp := ""
			if account.JoinedTimestamp != nil {
				joinedTimestamp = account.JoinedTimestamp.UTC().Format(time.RFC3339)
			}
			labels := map[string]string{}
			if state != "" {
				labels["state"] = state
			}
			inv.Resources = append(inv.Resources, Resource{
				ID: accountID, Name: aws.ToString(account.Name),
				Type: "aws.organizations.account", Provider: ProviderAWS,
				Labels: labels,
				Properties: map[string]any{
					"account_id":       accountID,
					"arn":              aws.ToString(account.Arn),
					"state":            state,
					"joined_method":    string(account.JoinedMethod),
					"joined_timestamp": joinedTimestamp,
					"paths":            account.Paths,
				},
			})
			accountCount++
		}

		nextToken = page.NextToken
		if nextToken == nil || strings.TrimSpace(*nextToken) == "" {
			break
		}
	}

	completed := time.Now().UTC()
	status := CoverageCompleted
	message := ""
	if accountCount == 0 {
		status = CoverageNoData
	}
	var coverageMessages []string
	if malformedAccounts > 0 {
		status = CoveragePartial
		coverageMessages = append(coverageMessages, fmt.Sprintf("%d organization account record(s) were skipped because they did not include an account ID", malformedAccounts))
	}
	if duplicateAccounts > 0 {
		status = CoveragePartial
		coverageMessages = append(coverageMessages, fmt.Sprintf("%d duplicate organization account record(s) were skipped", duplicateAccounts))
	}
	message = strings.Join(coverageMessages, "; ")
	inv.Coverage = append(inv.Coverage, Coverage{
		Provider: ProviderAWS, Category: "organization_accounts", Status: status,
		ResourceCount: accountCount, Message: message,
		StartedAt: accountsStarted, CompletedAt: completed,
		DurationMs: completed.Sub(accountsStarted).Milliseconds(),
	})
}

// awsInstanceResource converts an AWS EC2 instance into a normalized resource.
func awsInstanceResource(
	instance types.Instance,
	region string,
) Resource {
	id := aws.ToString(instance.InstanceId)

	name := ""
	labels := make(map[string]string)

	for _, tag := range instance.Tags {
		key := aws.ToString(tag.Key)
		value := aws.ToString(tag.Value)

		if key == "" {
			continue
		}

		labels[key] = value

		if key == "Name" {
			name = value
		}
	}

	securityGroups := make([]map[string]string, 0, len(instance.SecurityGroups))

	for _, group := range instance.SecurityGroups {
		securityGroups = append(securityGroups, map[string]string{
			"id":   aws.ToString(group.GroupId),
			"name": aws.ToString(group.GroupName),
		})
	}

	state := ""
	if instance.State != nil {
		state = string(instance.State.Name)
	}

	launchTime := ""
	if instance.LaunchTime != nil {
		launchTime = instance.LaunchTime.UTC().Format(time.RFC3339)
	}

	zone := ""
	if instance.Placement != nil {
		zone = aws.ToString(instance.Placement.AvailabilityZone)
	}

	properties := map[string]any{
		"instance_id":       id,
		"instance_type":     string(instance.InstanceType),
		"state":             state,
		"private_ip":        aws.ToString(instance.PrivateIpAddress),
		"public_ip":         aws.ToString(instance.PublicIpAddress),
		"vpc_id":            aws.ToString(instance.VpcId),
		"subnet_id":         aws.ToString(instance.SubnetId),
		"availability_zone": zone,
		"launch_time":       launchTime,
		"security_groups":   securityGroups,
	}

	return Resource{
		ID:         id,
		Name:       name,
		Type:       "aws.ec2.instance",
		Provider:   ProviderAWS,
		Region:     region,
		Zone:       zone,
		Labels:     labels,
		Properties: properties,
	}
}

// classifyAWSError converts AWS API errors into inventory coverage statuses.
func classifyAWSError(err error) CoverageStatus {
	if err == nil {
		return CoverageCompleted
	}

	var apiError smithy.APIError
	if !errors.As(err, &apiError) {
		return CoverageError
	}

	switch apiError.ErrorCode() {
	case "UnauthorizedOperation", "AccessDenied", "AccessDeniedException":
		return CoveragePermissionDenied

	case "AuthFailure", "ExpiredToken", "ExpiredTokenException":
		return CoverageNotConfigured

	case "OptInRequired", "UnsupportedOperation":
		return CoverageUnsupported

	default:
		return CoverageError
	}
}
