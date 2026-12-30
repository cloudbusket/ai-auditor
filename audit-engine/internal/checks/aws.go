package checks

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

// RunAWSChecks adds evidence-based AWS security findings.
func RunAWSChecks(report *Report, inv cloud.Inventory) {
	if report == nil || inv.Provider != cloud.ProviderAWS {
		return
	}

	if awsCoverageComplete(inv, "ec2_instances") {
		checkAWSPublicIPs(report, inv)
	}

	// EBS assessment is independent of EC2 network discovery coverage.
	if awsCoverageComplete(inv, "ec2_volumes") {
		checkAWSUnencryptedEBSVolumes(report, inv)
		checkAWSUnattachedEBSVolumes(report, inv)
	}

	requiredCoverage := []string{
		"ec2_instances",
		"ec2_subnets",
		"ec2_route_tables",
		"ec2_security_groups",
		"ec2_network_acls",
	}

	for _, category := range requiredCoverage {
		if !awsCoverageComplete(inv, category) {
			return
		}
	}

	checkAWSPublicSSHPaths(report, inv)
}

// checkAWSUnencryptedEBSVolumes reports EBS volumes explicitly confirmed
// as unencrypted. Missing or malformed encryption evidence is treated as unknown.
func checkAWSUnencryptedEBSVolumes(report *Report, inv cloud.Inventory) {
	type volumeIdentity struct {
		id     string
		region string
	}

	counts := make(map[volumeIdentity]int)
	for _, resource := range inv.Resources {
		if resource.Type != "aws.ec2.volume" {
			continue
		}
		id := strings.TrimSpace(resource.ID)
		if id == "" {
			continue
		}
		key := volumeIdentity{id: id, region: strings.TrimSpace(resource.Region)}
		counts[key]++
	}

	for _, resource := range inv.Resources {
		if resource.Type != "aws.ec2.volume" {
			continue
		}

		volumeID := strings.TrimSpace(resource.ID)
		if volumeID == "" {
			continue
		}

		key := volumeIdentity{
			id:     volumeID,
			region: strings.TrimSpace(resource.Region),
		}
		if counts[key] != 1 {
			continue
		}

		encrypted, known := resource.Properties["encrypted"].(bool)
		if !known || encrypted {
			continue
		}

		finding := Finding{
			ID:       "AWS003",
			Source:   "aws",
			Category: "storage_security",
			Asset:    volumeID,
			Status:   StatusWarning,
			Severity: "high",
			Message: fmt.Sprintf(
				"EBS volume %s is not encrypted",
				volumeID,
			),
			Description: "The collected AWS inventory explicitly reports that this EBS volume is unencrypted. " +
				"Data stored on the volume does not receive EBS encryption at rest. " +
				"This finding does not establish whether application-level encryption is in use.",
			Recommendation: "Plan a controlled migration to an encrypted replacement volume. " +
				"Create an application-consistent snapshot, create an encrypted copy using an approved KMS key, " +
				"restore a replacement volume, and schedule a controlled cutover. " +
				"Validate application integrity and recovery before retiring the original volume.",
			Evidence: map[string]any{
				"volume_id":                  volumeID,
				"account_id":                 inv.AccountID,
				"region":                     resource.Region,
				"availability_zone":          resource.Properties["availability_zone"],
				"encrypted":                  false,
				"kms_key_id":                 resource.Properties["kms_key_id"],
				"size_gib":                   resource.Properties["size_gib"],
				"volume_type":                resource.Properties["volume_type"],
				"state":                      resource.Properties["state"],
				"snapshot_id":                resource.Properties["snapshot_id"],
				"source_volume_id":           resource.Properties["source_volume_id"],
				"attachments":                resource.Properties["attachments"],
				"encryption_evidence_source": "DescribeVolumes",
			},
		}

		finding.Fingerprint = stableFingerprint(finding)
		report.Add(finding)
	}
}

// checkAWSUnattachedEBSVolumes reports EBS volumes explicitly observed
// in the available state. This indicates no current attachment, not necessarily
// waste or permission to delete the volume.
func checkAWSUnattachedEBSVolumes(report *Report, inv cloud.Inventory) {
	type volumeIdentity struct {
		id     string
		region string
	}

	counts := make(map[volumeIdentity]int)
	for _, resource := range inv.Resources {
		if resource.Type != "aws.ec2.volume" {
			continue
		}
		id := strings.TrimSpace(resource.ID)
		if id == "" {
			continue
		}
		key := volumeIdentity{id: id, region: strings.TrimSpace(resource.Region)}
		counts[key]++
	}

	for _, resource := range inv.Resources {
		if resource.Type != "aws.ec2.volume" {
			continue
		}

		volumeID := strings.TrimSpace(resource.ID)
		if volumeID == "" {
			continue
		}

		region := strings.TrimSpace(resource.Region)
		key := volumeIdentity{id: volumeID, region: region}

		// Duplicate identities are ambiguous. Do not choose one arbitrarily.
		if counts[key] != 1 {
			continue
		}

		state, ok := resource.Properties["state"].(string)
		if !ok || strings.ToLower(strings.TrimSpace(state)) != "available" {
			continue
		}

		finding := Finding{
			ID:       "AWS004",
			Source:   "aws",
			Category: "storage_cost",
			Asset:    volumeID,
			Status:   StatusWarning,
			Severity: "low",
			Message: fmt.Sprintf(
				"EBS volume %s is unattached",
				volumeID,
			),
			Description:    "AWS inventory reports this EBS volume in the available state, indicating that it has no current EC2 attachment. Provisioned EBS storage can continue to incur charges while the volume exists. This evidence does not establish that the volume is unused or safe to delete.",
			Recommendation: "Confirm the volume owner, purpose, retention requirements, and recovery dependencies. If it is no longer required, take and validate an appropriate snapshot where needed, then follow your organization's approved decommissioning process.",
			Evidence: map[string]any{
				"volume_id":         volumeID,
				"account_id":        inv.AccountID,
				"region":            region,
				"availability_zone": resource.Properties["availability_zone"],
				"state":             state,
				"size_gib":          resource.Properties["size_gib"],
				"volume_type":       resource.Properties["volume_type"],
				"create_time":       resource.Properties["create_time"],
				"snapshot_id":       resource.Properties["snapshot_id"],
				"volume_arn":        resource.Properties["volume_arn"],
				"evidence_source":   "DescribeVolumes",
			},
		}

		finding.Fingerprint = stableFingerprint(finding)
		report.Add(finding)
	}
}

// awsCoverageComplete ensures the inventory category was collected completely.
func awsCoverageComplete(inv cloud.Inventory, category string) bool {
	found := false

	for _, item := range inv.Coverage {
		if item.Provider != cloud.ProviderAWS ||
			item.Category != category {
			continue
		}

		found = true

		if item.Status != cloud.CoverageCompleted &&
			item.Status != cloud.CoverageNoData {
			return false
		}
	}

	return found
}

// checkAWSPublicIPs identifies EC2 instances assigned public IPv4 addresses.
// A public IP alone does not prove internet reachability.
func checkAWSPublicIPs(report *Report, inv cloud.Inventory) {
	for _, resource := range inv.Resources {
		if resource.Type != "aws.ec2.instance" {
			continue
		}

		publicIP, _ := resource.Properties["public_ip"].(string)
		publicIP = strings.TrimSpace(publicIP)

		if publicIP == "" {
			continue
		}

		instanceID := resource.ID
		if instanceID == "" {
			instanceID = resource.Name
		}

		report.Add(Finding{
			ID:       "AWS001",
			Source:   "aws",
			Category: "network_exposure",
			Asset:    instanceID,
			Status:   StatusWarning,
			Severity: "medium",
			Message: fmt.Sprintf(
				"EC2 instance %s has a public IPv4 address (%s)",
				instanceID,
				publicIP,
			),
			Description: "The instance is assigned a public IPv4 address. " +
				"This does not necessarily mean it is reachable from the internet; " +
				"reachability also depends on security groups, network ACLs, routes, " +
				"and host firewall rules.",
			Recommendation: "Review whether public access is required. " +
				"Where possible, use private subnets, a load balancer, " +
				"or controlled access through a bastion or VPN.",
			Evidence: map[string]any{
				"instance_id":       instanceID,
				"instance_name":     resource.Name,
				"public_ip":         publicIP,
				"instance_type":     resource.Properties["instance_type"],
				"state":             resource.Properties["state"],
				"vpc_id":            resource.Properties["vpc_id"],
				"subnet_id":         resource.Properties["subnet_id"],
				"security_groups":   resource.Properties["security_groups"],
				"availability_zone": resource.Properties["availability_zone"],
				"region":            resource.Region,
			},
		})
	}
}

// resolveAWSEffectiveRouteTable finds the effective route table for a subnet.
// It returns false when collection is incomplete or association evidence is
// missing, ambiguous, or not in the associated state.

func resolveAWSEffectiveRouteTable(
	inv cloud.Inventory,
	vpcID string,
	subnetID string,
) (cloud.Resource, bool) {
	resource, _, _, known := resolveAWSEffectiveRouteTableEvidence(
		inv, vpcID, subnetID,
	)
	return resource, known
}

// resolveAWSEffectiveRouteTableEvidence returns the effective route table,
// its actual selected association, and how that association was selected.
func resolveAWSEffectiveRouteTableEvidence(
	inv cloud.Inventory,
	vpcID string,
	subnetID string,
) (cloud.Resource, map[string]any, string, bool) {
	vpcID = strings.TrimSpace(vpcID)
	subnetID = strings.TrimSpace(subnetID)

	if !awsCoverageComplete(inv, "ec2_route_tables") ||
		vpcID == "" || subnetID == "" {
		return cloud.Resource{}, nil, "", false
	}

	type candidate struct {
		resource    cloud.Resource
		association map[string]any
	}

	var explicitMatches []candidate
	var mainMatches []candidate

	for _, resource := range inv.Resources {
		if resource.Provider != cloud.ProviderAWS ||
			resource.Type != "aws.ec2.route_table" {
			continue
		}

		tableVPC, ok := resource.Properties["vpc_id"].(string)
		if !ok || strings.TrimSpace(tableVPC) != vpcID {
			continue
		}

		value, exists := resource.Properties["associations"]
		if !exists {
			return cloud.Resource{}, nil, "", false
		}

		associations, ok := value.([]map[string]any)
		if !ok {
			return cloud.Resource{}, nil, "", false
		}

		for _, association := range associations {
			associatedSubnet, ok := association["subnet_id"].(string)
			if !ok {
				return cloud.Resource{}, nil, "", false
			}

			isMain, ok := association["main"].(bool)
			if !ok {
				return cloud.Resource{}, nil, "", false
			}

			state, ok := association["state"].(string)
			if !ok || strings.TrimSpace(state) == "" {
				return cloud.Resource{}, nil, "", false
			}

			match := candidate{
				resource:    resource,
				association: association,
			}

			if strings.TrimSpace(associatedSubnet) == subnetID {
				if state != "associated" {
					return cloud.Resource{}, nil, "", false
				}
				explicitMatches = append(explicitMatches, match)
			}

			if isMain {
				mainMatches = append(mainMatches, match)
			}
		}
	}

	if len(explicitMatches) == 1 {
		match := explicitMatches[0]
		associationID, ok := match.association["association_id"].(string)
		if !ok || strings.TrimSpace(associationID) == "" {
			return cloud.Resource{}, nil, "", false
		}
		return match.resource, match.association, "explicit_subnet", true
	}
	if len(explicitMatches) > 1 {
		return cloud.Resource{}, nil, "", false
	}

	if len(mainMatches) != 1 {
		return cloud.Resource{}, nil, "", false
	}

	match := mainMatches[0]
	state, ok := match.association["state"].(string)
	if !ok || state != "associated" {
		return cloud.Resource{}, nil, "", false
	}

	associationID, ok := match.association["association_id"].(string)
	if !ok || strings.TrimSpace(associationID) == "" {
		return cloud.Resource{}, nil, "", false
	}

	return match.resource, match.association, "vpc_main", true
}

// findAWSActiveInternetGatewayRoute returns the exact active IPv4 default
// route targeting an Internet Gateway.
func findAWSActiveInternetGatewayRoute(
	resource cloud.Resource,
) (map[string]any, bool) {
	if resource.Provider != cloud.ProviderAWS ||
		resource.Type != "aws.ec2.route_table" {
		return nil, false
	}

	routes, ok := resource.Properties["routes"].([]map[string]any)
	if !ok {
		return nil, false
	}

	var matches []map[string]any

	for _, route := range routes {
		destination, _ := route["destination_cidr"].(string)
		gatewayID, _ := route["gateway_id"].(string)
		state, _ := route["state"].(string)

		if destination == "0.0.0.0/0" &&
			strings.HasPrefix(gatewayID, "igw-") &&
			state == "active" {
			matches = append(matches, route)
		}
	}

	if len(matches) != 1 {
		return nil, false
	}

	return matches[0], true
}

// awsRouteTableHasActiveInternetGatewayRoute reports whether a route table
// contains an active IPv4 default route targeting an Internet Gateway.
func awsRouteTableHasActiveInternetGatewayRoute(resource cloud.Resource) bool {
	_, known := findAWSActiveInternetGatewayRoute(resource)
	return known
}

// findAWSUnrestrictedSSHGroups returns attached security groups that allow
// TCP/22 from every IPv4 source. The bool is false when collection is
// incomplete, so absence of a match is not incorrectly treated as safe.

// findAWSUnrestrictedSSHGroups returns attached security groups that allow
// TCP/22 from every IPv4 source. The bool is false when collection is
// incomplete, so absence of a match is not incorrectly treated as safe.
func findAWSUnrestrictedSSHGroups(
	inv cloud.Inventory,
	instance cloud.Resource,
) ([]string, bool) {
	groups, _, known := findAWSUnrestrictedSSHGroupEvidence(inv, instance)
	return groups, known
}

// findAWSUnrestrictedSSHGroupEvidence returns matching group IDs and the
// exact ingress rules proving unrestricted IPv4 SSH access.
func findAWSUnrestrictedSSHGroupEvidence(
	inv cloud.Inventory,
	instance cloud.Resource,
) ([]string, []map[string]any, bool) {
	if !awsCoverageComplete(inv, "ec2_security_groups") {
		return nil, nil, false
	}

	attachedValue, exists := instance.Properties["security_groups"]
	if !exists {
		return nil, nil, false
	}

	attached, ok := attachedValue.([]map[string]string)
	if !ok || len(attached) == 0 {
		return nil, nil, false
	}

	attachedIDs := make(map[string]struct{}, len(attached))
	for _, group := range attached {
		id := strings.TrimSpace(group["id"])
		if id == "" {
			return nil, nil, false
		}
		attachedIDs[id] = struct{}{}
	}

	found := make(map[string]struct{}, len(attachedIDs))
	matches := make(map[string]struct{})
	var evidence []map[string]any

	for _, resource := range inv.Resources {
		if resource.Provider != cloud.ProviderAWS ||
			resource.Type != "aws.ec2.security_group" {
			continue
		}

		groupID, _ := resource.Properties["group_id"].(string)
		groupID = strings.TrimSpace(groupID)

		if _, attached := attachedIDs[groupID]; !attached || groupID == "" {
			continue
		}
		if _, duplicate := found[groupID]; duplicate {
			return nil, nil, false
		}
		found[groupID] = struct{}{}

		rules, ok := resource.Properties["ingress_rules"].([]map[string]any)
		if !ok {
			return nil, nil, false
		}

		for ruleIndex, rule := range rules {
			protocol, ok := rule["protocol"].(string)
			if !ok || strings.TrimSpace(protocol) == "" {
				return nil, nil, false
			}
			protocol = strings.TrimSpace(protocol)

			allProtocols := protocol == "-1"
			tcpProtocol := protocol == "tcp" || protocol == "6"
			if !allProtocols && !tcpProtocol {
				continue
			}

			fromPort, toPort := int32(0), int32(65535)
			if tcpProtocol {
				var fromOK, toOK bool
				fromPort, fromOK = rule["from_port"].(int32)
				toPort, toOK = rule["to_port"].(int32)
				if !fromOK || !toOK ||
					fromPort < 0 || toPort > 65535 || fromPort > toPort {
					return nil, nil, false
				}
				if fromPort > 22 || toPort < 22 {
					continue
				}
			}

			cidrs, ok := rule["ipv4_ranges"].([]string)
			if !ok {
				return nil, nil, false
			}

			for _, cidr := range cidrs {
				if strings.TrimSpace(cidr) != "0.0.0.0/0" {
					continue
				}

				matches[groupID] = struct{}{}
				evidence = append(evidence, map[string]any{
					"security_group_id": groupID,
					"rule_index":        ruleIndex,
					"protocol":          protocol,
					"from_port":         fromPort,
					"to_port":           toPort,
					"source_ipv4_cidr":  "0.0.0.0/0",
				})
			}
		}
	}

	if len(found) != len(attachedIDs) {
		return nil, nil, false
	}

	result := make([]string, 0, len(matches))
	for groupID := range matches {
		result = append(result, groupID)
	}
	sort.Strings(result)

	sort.Slice(evidence, func(i, j int) bool {
		if evidence[i]["security_group_id"] != evidence[j]["security_group_id"] {
			return evidence[i]["security_group_id"].(string) <
				evidence[j]["security_group_id"].(string)
		}
		return evidence[i]["rule_index"].(int) < evidence[j]["rule_index"].(int)
	})

	return result, evidence, true
}

// resolveAWSNetworkACL finds the single network ACL associated with a subnet.
// It returns false when collection or association evidence is incomplete
// or ambiguous.
func resolveAWSNetworkACL(
	inv cloud.Inventory,
	subnetID string,
) (cloud.Resource, bool) {
	resource, _, known := resolveAWSNetworkACLAssociation(inv, subnetID)
	return resource, known
}

// resolveAWSNetworkACLAssociation returns the unique network ACL associated
// with the subnet and the exact association record proving that relationship.
func resolveAWSNetworkACLAssociation(
	inv cloud.Inventory,
	subnetID string,
) (cloud.Resource, map[string]string, bool) {
	subnetID = strings.TrimSpace(subnetID)
	if !awsCoverageComplete(inv, "ec2_network_acls") || subnetID == "" {
		return cloud.Resource{}, nil, false
	}

	type candidate struct {
		resource    cloud.Resource
		association map[string]string
	}

	var matches []candidate

	for _, resource := range inv.Resources {
		if resource.Provider != cloud.ProviderAWS ||
			resource.Type != "aws.ec2.network_acl" {
			continue
		}

		value, exists := resource.Properties["associations"]
		if !exists {
			return cloud.Resource{}, nil, false
		}

		associations, ok := value.([]map[string]string)
		if !ok {
			return cloud.Resource{}, nil, false
		}

		for _, association := range associations {
			associatedSubnet := strings.TrimSpace(association["subnet_id"])
			if associatedSubnet == "" {
				return cloud.Resource{}, nil, false
			}

			if associatedSubnet == subnetID {
				associationID := strings.TrimSpace(association["association_id"])
				if associationID == "" {
					return cloud.Resource{}, nil, false
				}

				matches = append(matches, candidate{
					resource:    resource,
					association: association,
				})
			}
		}
	}

	if len(matches) != 1 {
		return cloud.Resource{}, nil, false
	}

	return matches[0].resource, matches[0].association, true
}

// awsNetworkACLAllowsIPv4TCPRange proves whether a network ACL permits
// all IPv4 sources across the requested TCP port range in one direction.
//
// It evaluates rules in ascending rule-number order. A narrower preceding
// deny rule prevents a claim of unrestricted access. A universal allow
// rule must cover the complete requested port range.
//
// allowed=false with known=true means unrestricted access was not proven;
// it does not necessarily mean every source or port is blocked.
func awsNetworkACLAllowsIPv4TCPRange(
	resource cloud.Resource,
	egress bool,
	fromPort int32,
	toPort int32,
) (bool, bool) {
	allowed, known, _ := awsNetworkACLAllowsIPv4TCPRangeWithEvidence(
		resource, egress, fromPort, toPort,
	)
	return allowed, known
}

// awsNetworkACLAllowsIPv4TCPRangeWithEvidence evaluates NACL first-match
// behavior and returns the exact allow rules contributing to a complete
// IPv4 TCP port-range decision.
func awsNetworkACLAllowsIPv4TCPRangeWithEvidence(
	resource cloud.Resource,
	egress bool,
	fromPort int32,
	toPort int32,
) (bool, bool, []map[string]any) {
	if resource.Provider != cloud.ProviderAWS ||
		resource.Type != "aws.ec2.network_acl" ||
		fromPort < 0 || toPort > 65535 || fromPort > toPort {
		return false, false, nil
	}

	value, exists := resource.Properties["entries"]
	if !exists {
		return false, false, nil
	}

	entries, ok := value.([]map[string]any)
	if !ok {
		return false, false, nil
	}

	type aclRule struct {
		number   int32
		protocol string
		action   string
		egress   bool
		prefix   netip.Prefix
		cidr     string
		from     int32
		to       int32
	}

	rules := make([]aclRule, 0, len(entries))

	for _, entry := range entries {
		number, ok := entry["rule_number"].(int32)
		if !ok || number < 1 || number > 32767 {
			return false, false, nil
		}

		protocol, ok := entry["protocol"].(string)
		if !ok || strings.TrimSpace(protocol) == "" {
			return false, false, nil
		}

		action, ok := entry["rule_action"].(string)
		if !ok || (action != "allow" && action != "deny") {
			return false, false, nil
		}

		direction, ok := entry["egress"].(bool)
		if !ok {
			return false, false, nil
		}

		cidr, ok := entry["ipv4_cidr"].(string)
		if !ok {
			return false, false, nil
		}

		protocol = strings.TrimSpace(protocol)
		cidr = strings.TrimSpace(cidr)

		rule := aclRule{
			number:   number,
			protocol: protocol,
			action:   action,
			egress:   direction,
			cidr:     cidr,
		}

		if cidr != "" {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil || !prefix.Addr().Is4() {
				return false, false, nil
			}
			rule.prefix = prefix.Masked()
		}

		if protocol == "6" || protocol == "tcp" {
			portValue, exists := entry["port_range"]
			if !exists {
				return false, false, nil
			}

			ports, ok := portValue.(map[string]int32)
			if !ok {
				return false, false, nil
			}

			rule.from, ok = ports["from"]
			if !ok {
				return false, false, nil
			}

			rule.to, ok = ports["to"]
			if !ok || rule.from < 0 ||
				rule.to > 65535 || rule.from > rule.to {
				return false, false, nil
			}
		} else if protocol != "-1" {
			continue
		}

		rules = append(rules, rule)
	}

	sort.Slice(rules, func(i, j int) bool {
		if rules[i].egress != rules[j].egress {
			return !rules[i].egress
		}
		return rules[i].number < rules[j].number
	})

	// NACL rule numbers are unique within each direction, not globally.
	for i := 1; i < len(rules); i++ {
		if rules[i-1].egress == rules[i].egress &&
			rules[i-1].number == rules[i].number {
			return false, false, nil
		}
	}

	boundaries := map[int32]struct{}{
		fromPort:   {},
		toPort + 1: {},
	}

	for _, rule := range rules {
		if rule.egress != egress ||
			(rule.protocol != "-1" &&
				rule.protocol != "6" &&
				rule.protocol != "tcp") {
			continue
		}

		if rule.protocol == "-1" {
			continue
		}

		if rule.from > fromPort && rule.from <= toPort {
			boundaries[rule.from] = struct{}{}
		}
		if rule.to >= fromPort && rule.to < toPort {
			boundaries[rule.to+1] = struct{}{}
		}
	}

	ports := make([]int32, 0, len(boundaries))
	for port := range boundaries {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool {
		return ports[i] < ports[j]
	})

	var evidence []map[string]any
	seenEvidence := make(map[string]struct{})

	for i := 0; i < len(ports)-1; i++ {
		segmentFrom := ports[i]
		segmentTo := ports[i+1] - 1

		undecided := []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
		}

		for _, rule := range rules {
			if rule.egress != egress {
				continue
			}

			if rule.protocol == "6" || rule.protocol == "tcp" {
				if segmentFrom < rule.from || segmentFrom > rule.to {
					continue
				}
			}

			if rule.prefix == (netip.Prefix{}) {
				continue
			}

			var remaining []netip.Prefix
			matchedAny := false

			for _, source := range undecided {
				overlap := source.Bits() <= rule.prefix.Bits() &&
					source.Contains(rule.prefix.Addr())

				if !overlap && !rule.prefix.Contains(source.Addr()) {
					remaining = append(remaining, source)
					continue
				}

				matchedAny = true
				remaining = append(
					remaining,
					subtractAWSIPv4Prefix(source, rule.prefix)...,
				)
			}

			if matchedAny && rule.action == "deny" {
				return false, true, nil
			}

			if matchedAny && rule.action == "allow" {
				key := fmt.Sprintf(
					"%t|%d|%d|%d",
					rule.egress, rule.number, segmentFrom, segmentTo,
				)

				if _, exists := seenEvidence[key]; !exists {
					seenEvidence[key] = struct{}{}

					evidence = append(evidence, map[string]any{
						"rule_number":       rule.number,
						"action":            rule.action,
						"egress":            rule.egress,
						"protocol":          rule.protocol,
						"ipv4_cidr":         rule.cidr,
						"rule_port_from":    rule.from,
						"rule_port_to":      rule.to,
						"matched_port_from": segmentFrom,
						"matched_port_to":   segmentTo,
					})
				}
			}

			undecided = remaining
			if len(undecided) == 0 {
				break
			}
		}

		if len(undecided) > 0 {
			return false, true, nil
		}
	}

	return true, true, evidence
}

func subtractAWSIPv4Prefix(
	source netip.Prefix,
	cut netip.Prefix,
) []netip.Prefix {
	source = source.Masked()
	cut = cut.Masked()

	if !source.Contains(cut.Addr()) &&
		!cut.Contains(source.Addr()) {
		return []netip.Prefix{source}
	}

	if cut.Bits() <= source.Bits() {
		return nil
	}

	var result []netip.Prefix
	pending := source

	for pending.Bits() < cut.Bits() {
		left, right := splitAWSIPv4Prefix(pending)

		if left.Contains(cut.Addr()) {
			result = append(result, right)
			pending = left
		} else {
			result = append(result, left)
			pending = right
		}
	}

	return result
}

func splitAWSIPv4Prefix(prefix netip.Prefix) (netip.Prefix, netip.Prefix) {
	prefix = prefix.Masked()
	bits := prefix.Bits() + 1

	left := netip.PrefixFrom(prefix.Addr(), bits).Masked()

	address := prefix.Addr().As4()
	bit := prefix.Bits()
	address[bit/8] |= byte(1 << (7 - uint(bit%8)))

	right := netip.PrefixFrom(netip.AddrFrom4(address), bits).Masked()
	return left, right
}

// resolveAWSInstanceSubnet validates the subnet identity and VPC association.
// It returns false when collection or subnet evidence is incomplete or ambiguous.
func resolveAWSInstanceSubnet(
	inv cloud.Inventory,
	vpcID string,
	subnetID string,
) (cloud.Resource, bool) {
	vpcID = strings.TrimSpace(vpcID)
	subnetID = strings.TrimSpace(subnetID)

	if !awsCoverageComplete(inv, "ec2_subnets") ||
		vpcID == "" || subnetID == "" {
		return cloud.Resource{}, false
	}

	var match cloud.Resource
	found := false

	for _, resource := range inv.Resources {
		if resource.Provider != cloud.ProviderAWS ||
			resource.Type != "aws.ec2.subnet" {
			continue
		}

		id, ok := resource.Properties["subnet_id"].(string)
		if !ok || strings.TrimSpace(id) == "" {
			id = resource.ID
		}

		if strings.TrimSpace(id) != subnetID {
			continue
		}

		if found {
			return cloud.Resource{}, false
		}
		found = true

		subnetVPC, ok := resource.Properties["vpc_id"].(string)
		if !ok || strings.TrimSpace(subnetVPC) != vpcID {
			return cloud.Resource{}, false
		}

		state, ok := resource.Properties["state"].(string)
		if !ok || strings.TrimSpace(state) != "available" {
			return cloud.Resource{}, false
		}

		match = resource
	}

	if !found {
		return cloud.Resource{}, false
	}

	return match, true
}

// checkAWSPublicSSHPaths identifies running EC2 instances with a
// potentially exposed IPv4 SSH network path.
// Host firewall and SSH service availability are not assessed.
func checkAWSPublicSSHPaths(report *Report, inv cloud.Inventory) {
	for _, instance := range inv.Resources {
		if instance.Provider != cloud.ProviderAWS ||
			instance.Type != "aws.ec2.instance" {
			continue
		}

		state, ok := instance.Properties["state"].(string)
		if !ok || strings.TrimSpace(state) != "running" {
			continue
		}

		publicIP, _ := instance.Properties["public_ip"].(string)
		publicIP = strings.TrimSpace(publicIP)
		if publicIP == "" {
			continue
		}

		vpcID, _ := instance.Properties["vpc_id"].(string)
		subnetID, _ := instance.Properties["subnet_id"].(string)

		if _, known := resolveAWSInstanceSubnet(inv, vpcID, subnetID); !known {
			continue
		}

		routeTable, routeAssociation, routeSelection, known :=
			resolveAWSEffectiveRouteTableEvidence(inv, vpcID, subnetID)
		if !known {
			continue
		}

		internetGatewayRoute, known :=
			findAWSActiveInternetGatewayRoute(routeTable)
		if !known {
			continue
		}

		securityGroups, securityGroupRules, known :=
			findAWSUnrestrictedSSHGroupEvidence(inv, instance)
		if !known || len(securityGroups) == 0 || len(securityGroupRules) == 0 {
			continue
		}

		sort.Strings(securityGroups)

		networkACL, naclAssociation, known :=
			resolveAWSNetworkACLAssociation(inv, subnetID)
		if !known {
			continue
		}

		inboundAllowed, inboundKnown, inboundEvidence :=
			awsNetworkACLAllowsIPv4TCPRangeWithEvidence(
				networkACL, false, 22, 22,
			)

		outboundAllowed, outboundKnown, outboundEvidence :=
			awsNetworkACLAllowsIPv4TCPRangeWithEvidence(
				networkACL, true, 1024, 65535,
			)

		if !inboundKnown || !outboundKnown ||
			!inboundAllowed || !outboundAllowed ||
			len(inboundEvidence) == 0 || len(outboundEvidence) == 0 {
			continue
		}

		instanceID := instance.ID
		if instanceID == "" {
			instanceID = instance.Name
		}

		report.Add(Finding{
			ID:       "AWS002",
			Source:   "aws",
			Category: "network_exposure",
			Asset:    instanceID,
			Status:   StatusWarning,
			Severity: "high",
			Message: fmt.Sprintf(
				"EC2 instance %s has a potentially internet-exposed SSH network path",
				instanceID,
			),
			Description:    "The running instance has a public IPv4 address, an active IPv4 default route to an Internet Gateway, an attached security group allowing TCP/22 from 0.0.0.0/0, and an associated network ACL permitting the required inbound and outbound IPv4 TCP traffic. This establishes a potentially exposed network path, not successful host-level access. The host firewall and SSH service state were not assessed.",
			Recommendation: "Restrict SSH ingress to approved administrative source CIDRs or remove direct public SSH access. Prefer private instances with controlled administration through Systems Manager, a bastion, or a VPN. Reassess after changing the security group, route, or network ACL.",
			Evidence: map[string]any{
				"instance_id":                       instanceID,
				"public_ip":                         publicIP,
				"instance_state":                    state,
				"vpc_id":                            vpcID,
				"subnet_id":                         subnetID,
				"route_table_id":                    routeTable.ID,
				"route_table_association_id":        routeAssociation["association_id"],
				"route_table_association_subnet_id": routeAssociation["subnet_id"],
				"route_table_association_main":      routeAssociation["main"],
				"route_table_association_state":     routeAssociation["state"],
				"route_table_association_selection": routeSelection,
				"internet_gateway_route":            "0.0.0.0/0",
				"internet_gateway_id":               internetGatewayRoute["gateway_id"],
				"internet_gateway_route_state":      internetGatewayRoute["state"],
				"internet_gateway_route_origin":     internetGatewayRoute["origin"],
				"security_groups_allowing_ssh":      securityGroups,
				"security_group_rules":              securityGroupRules,
				"network_acl_id":                    networkACL.ID,
				"network_acl_association_id":        naclAssociation["association_id"],
				"network_acl_association_subnet_id": naclAssociation["subnet_id"],
				"network_acl_ingress_rules":         inboundEvidence,
				"network_acl_egress_rules":          outboundEvidence,
				"inbound_tcp_22_allowed":            inboundAllowed,
				"outbound_tcp_ephemeral_allowed":    outboundAllowed,
				"host_firewall_assessed":            false,
				"ssh_service_assessed":              false,
				"region":                            instance.Region,
			},
		})
	}
}
