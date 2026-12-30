package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func buildAWSRouteTableRelationships(inv cloud.Inventory, g *Graph) {
	if g == nil {
		return
	}

	// No discovered route tables means there are no route-table
	// relationships to derive. Coverage remains available on the graph.
	hasRouteTables := false
	for _, resource := range inv.Resources {
		if resource.Type == "aws.ec2.route_table" &&
			(resource.Provider == "" || resource.Provider == cloud.ProviderAWS) {
			hasRouteTables = true
			break
		}
	}
	if !hasRouteTables {
		return
	}

	if !awsGraphCoverageComplete(inv, "ec2_route_tables") ||
		!awsGraphCoverageComplete(inv, "ec2_subnets") {
		g.Diagnostics = append(g.Diagnostics, Diagnostic{
			Code:     "GRAPH_ROUTE_TABLE_COVERAGE_INCOMPLETE",
			Severity: "warning",
			Message:  "Effective subnet route-table relationships were not inferred because route-table or subnet discovery coverage is incomplete.",
		})
		return
	}

	type association struct {
		table    cloud.Resource
		id       string
		state    string
		subnetID string
		main     bool
	}

	var tables []cloud.Resource
	var subnets []cloud.Resource

	for _, resource := range inv.Resources {
		if resource.Provider != "" && resource.Provider != cloud.ProviderAWS {
			continue
		}
		switch resource.Type {
		case "aws.ec2.route_table":
			tables = append(tables, resource)
		case "aws.ec2.subnet":
			subnets = append(subnets, resource)
		}
	}

	sort.Slice(tables, func(i, j int) bool {
		return tables[i].ID < tables[j].ID
	})
	sort.Slice(subnets, func(i, j int) bool {
		return subnets[i].ID < subnets[j].ID
	})

	observed := make(map[string]bool, len(g.Nodes))
	for _, node := range g.Nodes {
		if node.State == NodeObserved {
			observed[node.ID] = true
		}
	}

	diagnostic := func(code, resource, message string) {
		g.Diagnostics = append(g.Diagnostics, Diagnostic{
			Code:     code,
			Severity: "warning",
			Resource: resource,
			Message:  message,
		})
	}

	addAssociationEdge := func(subnet, table cloud.Resource, associationID, associationSubnetID string, main bool, state, selection string) {
		accountID := strings.TrimSpace(inv.AccountID)
		region := strings.TrimSpace(subnet.Region)

		sourceID := makeNodeID(
			cloud.ProviderAWS, accountID, region,
			"aws.ec2.subnet", strings.TrimSpace(subnet.ID),
		)
		targetID := makeNodeID(
			cloud.ProviderAWS, accountID, region,
			"aws.ec2.route_table", strings.TrimSpace(table.ID),
		)

		if !observed[sourceID] || !observed[targetID] {
			diagnostic(
				"GRAPH_ROUTE_TABLE_ENDPOINT_NOT_OBSERVED",
				subnet.ID,
				"An effective route-table association references a subnet or route table that is not present as an observed graph node.",
			)
			return
		}

		provenance := Provenance{
			ResourceID: table.ID,
			Property:   "associations",
			Attributes: map[string]any{
				"association_id":      associationID,
				"subnet_id":           associationSubnetID,
				"effective_subnet_id": subnet.ID,
				"main":                main,
				"route_table_id":      table.ID,
				"state":               state,
				"selection":           selection,
			},
		}

		id := fmt.Sprintf(
			"%s|%s|%s|%s|%s|%s",
			sourceID,
			RelationshipSubnetRouteTable,
			targetID,
			provenance.ResourceID,
			provenance.Property,
			selection+"|"+associationID,
		)

		for _, existing := range g.Edges {
			if existing.ID == id {
				return
			}
		}

		g.Edges = append(g.Edges, Edge{
			ID:         id,
			Source:     sourceID,
			Target:     targetID,
			Type:       RelationshipSubnetRouteTable,
			Resolution: ResolutionResolved,
			Provenance: provenance,
		})
	}

	for _, subnet := range subnets {
		subnetID := strings.TrimSpace(subnet.ID)
		vpcID := propertyString(subnet.Properties, "vpc_id")
		region := strings.TrimSpace(subnet.Region)

		if subnetID == "" || vpcID == "" {
			diagnostic(
				"GRAPH_ROUTE_TABLE_SUBNET_IDENTITY_INCOMPLETE",
				subnetID,
				"Subnet ID or VPC ID is missing; its effective route table could not be determined.",
			)
			continue
		}

		var explicit []association
		var main []association
		associationEvidenceIncomplete := false

		for _, table := range tables {
			if strings.TrimSpace(table.Region) != region ||
				propertyString(table.Properties, "vpc_id") != vpcID {
				continue
			}

			raw, exists := table.Properties["associations"]
			if !exists {
				associationEvidenceIncomplete = true
				diagnostic(
					"GRAPH_ROUTE_TABLE_ASSOCIATIONS_MISSING",
					table.ID,
					"Route-table association data is missing; effective subnet route-table relationships cannot be determined safely.",
				)
				continue
			}

			associations, valid := raw.([]map[string]any)
			if !valid {
				associationEvidenceIncomplete = true
				diagnostic(
					"GRAPH_ROUTE_TABLE_ASSOCIATIONS_INVALID",
					table.ID,
					"Route-table associations do not have the expected []map[string]any format.",
				)
				continue
			}

			for _, item := range associations {
				associatedSubnet, subnetOK := item["subnet_id"].(string)
				isMain, mainOK := item["main"].(bool)
				associationID, idOK := item["association_id"].(string)
				state, stateOK := item["state"].(string)

				if !subnetOK || !mainOK || !idOK || !stateOK {
					associationEvidenceIncomplete = true
					diagnostic(
						"GRAPH_ROUTE_TABLE_ASSOCIATION_INVALID",
						table.ID,
						"A route-table association is missing or has an invalid subnet ID, main flag, association ID, or state.",
					)
					continue
				}

				entry := association{
					table:    table,
					id:       strings.TrimSpace(associationID),
					state:    strings.TrimSpace(state),
					subnetID: strings.TrimSpace(associatedSubnet),
					main:     isMain,
				}

				if entry.subnetID == subnetID && !entry.main {
					explicit = append(explicit, entry)
				} else if entry.main {
					main = append(main, entry)
				}
			}
		}

		// Missing or malformed association data makes effective selection
		// uncertain. Never resolve using only the remaining partial evidence.
		if associationEvidenceIncomplete {
			continue
		}

		// An explicit association takes precedence, including one that is
		// pending or disassociating. Never silently substitute the main table.
		if len(explicit) > 0 {
			if len(explicit) != 1 {
				diagnostic(
					"GRAPH_ROUTE_TABLE_ASSOCIATION_AMBIGUOUS",
					subnetID,
					"Multiple explicit route-table associations match this subnet; no effective route table was selected.",
				)
				continue
			}

			entry := explicit[0]
			if entry.id == "" || entry.state != "associated" {
				diagnostic(
					"GRAPH_ROUTE_TABLE_ASSOCIATION_NOT_ACTIVE",
					subnetID,
					"The explicit route-table association is missing its association ID or is not in the associated state; main-table fallback was not used.",
				)
				continue
			}

			addAssociationEdge(subnet, entry.table, entry.id, entry.subnetID, entry.main, entry.state, "explicit")
			continue
		}

		if len(main) != 1 {
			code := "GRAPH_ROUTE_TABLE_MAIN_ASSOCIATION_MISSING"
			message := "No unique main route-table association was found for this subnet."
			if len(main) > 1 {
				code = "GRAPH_ROUTE_TABLE_ASSOCIATION_AMBIGUOUS"
				message = "Multiple main route-table associations match this subnet's VPC."
			}
			diagnostic(code, subnetID, message)
			continue
		}

		entry := main[0]
		if entry.id == "" || entry.state != "associated" {
			diagnostic(
				"GRAPH_ROUTE_TABLE_ASSOCIATION_NOT_ACTIVE",
				subnetID,
				"The main route-table association is missing its association ID or is not in the associated state.",
			)
			continue
		}

		addAssociationEdge(subnet, entry.table, entry.id, entry.subnetID, entry.main, entry.state, "vpc_main")
	}
}

func awsGraphCoverageComplete(inv cloud.Inventory, category string) bool {
	found := false

	for _, coverage := range inv.Coverage {
		if coverage.Provider != cloud.ProviderAWS || coverage.Category != category {
			continue
		}
		found = true
		if coverage.Status != cloud.CoverageCompleted {
			return false
		}
	}

	return found
}
