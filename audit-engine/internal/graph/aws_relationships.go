package graph

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func buildAWSRelationships(inv cloud.Inventory, g *Graph) {
	if g == nil {
		return
	}

	nodes := make(map[string]Node, len(g.Nodes))
	nodesByID := make(map[string]Node, len(g.Nodes))
	for _, node := range g.Nodes {
		nodes[nodeIdentityKey(node.Provider, node.AccountID, node.Region, node.Type, node.ResourceID)] = node
		nodesByID[node.ID] = node
	}

	edgeIDs := make(map[string]bool)

	addDiagnostic := func(code, resource, message string) {
		g.Diagnostics = append(g.Diagnostics, Diagnostic{
			Code:     code,
			Severity: "warning",
			Resource: resource,
			Message:  message,
		})
	}

	ensureReference := func(resourceID, resourceType, region string) string {
		resourceID = strings.TrimSpace(resourceID)
		if resourceID == "" {
			return ""
		}

		accountID := strings.TrimSpace(inv.AccountID)
		key := nodeIdentityKey(cloud.ProviderAWS, accountID, region, resourceType, resourceID)
		if node, ok := nodes[key]; ok {
			return node.ID
		}

		node := Node{
			ID:         makeNodeID(cloud.ProviderAWS, accountID, region, resourceType, resourceID),
			ResourceID: resourceID,
			Type:       resourceType,
			Provider:   cloud.ProviderAWS,
			AccountID:  accountID,
			Region:     region,
			State:      NodeReferenced,
		}
		nodes[key] = node
		nodesByID[node.ID] = node
		g.Nodes = append(g.Nodes, node)
		return node.ID
	}

	addEdge := func(sourceID, targetID string, relationship Relationship, provenance Provenance) {
		if sourceID == "" || targetID == "" {
			return
		}

		attributes, err := json.Marshal(provenance.Attributes)
		if err != nil {
			addDiagnostic(
				"GRAPH_PROVENANCE_SERIALIZATION_FAILED",
				provenance.ResourceID,
				"Relationship provenance could not be serialized; the edge was excluded.",
			)
			return
		}

		id := fmt.Sprintf(
			"%s|%s|%s|%s|%s|%s",
			sourceID,
			relationship,
			targetID,
			provenance.ResourceID,
			provenance.Property,
			string(attributes),
		)

		if edgeIDs[id] {
			return
		}
		edgeIDs[id] = true

		resolution := ResolutionUnresolved
		if target, exists := nodesByID[targetID]; exists && target.State == NodeObserved {
			resolution = ResolutionResolved
		}

		g.Edges = append(g.Edges, Edge{
			ID:         id,
			Source:     sourceID,
			Target:     targetID,
			Type:       relationship,
			Resolution: resolution,
			Provenance: provenance,
		})
	}

	observedNode := func(resource cloud.Resource) (Node, bool) {
		key := nodeIdentityKey(
			cloud.ProviderAWS,
			strings.TrimSpace(inv.AccountID),
			strings.TrimSpace(resource.Region),
			resource.Type,
			strings.TrimSpace(resource.ID),
		)
		node, ok := nodes[key]
		return node, ok && node.State == NodeObserved
	}

	for _, resource := range inv.Resources {
		if !isAWSGraphResourceType(resource.Type) {
			continue
		}

		source, ok := observedNode(resource)
		if !ok {
			continue
		}

		region := strings.TrimSpace(resource.Region)
		resourceID := strings.TrimSpace(resource.ID)

		// Resource-to-VPC relationship.
		if vpcID, exists := resource.Properties["vpc_id"]; exists {
			value, valid := vpcID.(string)
			if !valid {
				addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
					"Property vpc_id is not a string; the VPC relationship was not created.")
			} else if value = strings.TrimSpace(value); value != "" {
				targetID := ensureReference(value, "aws.ec2.vpc", region)
				addEdge(source.ID, targetID, RelationshipResourceVPC, Provenance{
					ResourceID: resourceID,
					Property:   "vpc_id",
					Attributes: map[string]any{"vpc_id": value},
				})
			}
		}

		switch resource.Type {
		case "aws.ec2.instance":
			// Instance-to-subnet relationship.
			if subnetValue, exists := resource.Properties["subnet_id"]; exists {
				subnetID, valid := subnetValue.(string)
				if !valid {
					addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
						"Property subnet_id is not a string; the subnet relationship was not created.")
				} else if subnetID = strings.TrimSpace(subnetID); subnetID != "" {
					targetID := ensureReference(subnetID, "aws.ec2.subnet", region)
					addEdge(source.ID, targetID, RelationshipInstanceSubnet, Provenance{
						ResourceID: resourceID,
						Property:   "subnet_id",
						Attributes: map[string]any{"subnet_id": subnetID},
					})
				}
			}

			// Instance-to-security-group relationships.
			if value, exists := resource.Properties["security_groups"]; exists {
				groups, valid := value.([]map[string]string)
				if !valid {
					addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
						"Property security_groups does not have the expected []map[string]string format.")
					continue
				}

				for _, group := range groups {
					groupID := strings.TrimSpace(group["id"])
					if groupID == "" {
						addDiagnostic("GRAPH_RELATIONSHIP_REFERENCE_MISSING", resourceID,
							"An instance security-group entry has no group ID.")
						continue
					}

					targetID := ensureReference(groupID, "aws.ec2.security_group", region)
					addEdge(source.ID, targetID, RelationshipInstanceSecurityGroup, Provenance{
						ResourceID: resourceID,
						Property:   "security_groups",
						Attributes: map[string]any{
							"group_id":   groupID,
							"group_name": strings.TrimSpace(group["name"]),
						},
					})
				}
			}

		case "aws.ec2.volume":
			// Only confirmed attachments to observed instances become graph edges.
			value, exists := resource.Properties["attachments"]
			if !exists {
				addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_MISSING", resourceID,
					"Volume attachment data is missing; instance-to-volume relationships were not inferred.")
				continue
			}

			attachments, valid := value.([]map[string]any)
			if !valid {
				addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
					"Volume attachments do not have the expected []map[string]any format.")
				continue
			}

			for attachmentIndex, attachment := range attachments {
				stateValue, stateOK := attachment["state"].(string)
				if !stateOK || strings.TrimSpace(stateValue) == "" {
					addDiagnostic("GRAPH_RELATIONSHIP_ATTACHMENT_INVALID", resourceID,
						fmt.Sprintf("Volume attachment %d has missing or invalid state evidence.", attachmentIndex))
					continue
				}

				state := strings.TrimSpace(stateValue)
				if state != "attached" {
					continue
				}

				instanceValue, instanceOK := attachment["instance_id"].(string)
				volumeValue, volumeOK := attachment["volume_id"].(string)
				if !instanceOK || !volumeOK {
					addDiagnostic("GRAPH_RELATIONSHIP_ATTACHMENT_INVALID", resourceID,
						fmt.Sprintf("Attached volume record %d is missing valid instance_id or volume_id evidence.", attachmentIndex))
					continue
				}

				instanceID := strings.TrimSpace(instanceValue)
				attachmentVolumeID := strings.TrimSpace(volumeValue)

				if instanceID == "" || attachmentVolumeID == "" || attachmentVolumeID != resourceID {
					addDiagnostic("GRAPH_RELATIONSHIP_ATTACHMENT_INVALID", resourceID,
						fmt.Sprintf("Attached volume record %d has a missing instance ID or a volume ID that does not match the observed volume.", attachmentIndex))
					continue
				}

				instanceKey := nodeIdentityKey(
					cloud.ProviderAWS,
					strings.TrimSpace(inv.AccountID),
					region,
					"aws.ec2.instance",
					instanceID,
				)
				instanceNode, instanceObserved := nodes[instanceKey]
				if !instanceObserved || instanceNode.State != NodeObserved {
					addDiagnostic("GRAPH_RELATIONSHIP_INSTANCE_NOT_OBSERVED", resourceID,
						fmt.Sprintf("Attached instance %s was not observed in the same AWS account and region; the volume relationship was excluded.", instanceID))
					continue
				}

				deleteOnTermination := attachment["delete_on_termination"]
				if deleteOnTermination != nil {
					if _, valid := deleteOnTermination.(bool); !valid {
						addDiagnostic("GRAPH_RELATIONSHIP_ATTACHMENT_INVALID", resourceID,
							fmt.Sprintf("Volume attachment %d has an invalid delete_on_termination value.", attachmentIndex))
						continue
					}
				}

				addEdge(instanceNode.ID, source.ID, RelationshipInstanceVolume, Provenance{
					ResourceID: resourceID,
					Property:   "attachments",
					Attributes: map[string]any{
						"attachment_index":      attachmentIndex,
						"instance_id":           instanceID,
						"volume_id":             attachmentVolumeID,
						"state":                 state,
						"device":                strings.TrimSpace(func() string { value, _ := attachment["device"].(string); return value }()),
						"attach_time":           strings.TrimSpace(func() string { value, _ := attachment["attach_time"].(string); return value }()),
						"delete_on_termination": deleteOnTermination,
					},
				})
			}

		case "aws.ec2.network_acl":
			// Network ACL-to-subnet associations.
			if value, exists := resource.Properties["associations"]; exists {
				associations, valid := value.([]map[string]string)
				if !valid {
					addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
						"Network ACL associations do not have the expected []map[string]string format.")
					continue
				}

				for _, association := range associations {
					subnetID := strings.TrimSpace(association["subnet_id"])
					associationID := strings.TrimSpace(association["association_id"])
					if subnetID == "" || associationID == "" {
						addDiagnostic("GRAPH_RELATIONSHIP_REFERENCE_MISSING", resourceID,
							"A network ACL association is missing its subnet ID or association ID.")
						continue
					}

					targetID := ensureReference(subnetID, "aws.ec2.subnet", region)
					addEdge(targetID, source.ID, RelationshipSubnetNetworkACL, Provenance{
						ResourceID: resourceID,
						Property:   "associations",
						Attributes: map[string]any{
							"association_id": associationID,
							"subnet_id":      subnetID,
						},
					})
				}
			}

		case "aws.ec2.security_group":
			// Security-group-to-security-group references in ingress and egress rules.
			for _, direction := range []string{"ingress_rules", "egress_rules"} {
				value, exists := resource.Properties[direction]
				if !exists {
					continue
				}

				rules, valid := value.([]map[string]any)
				if !valid {
					addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
						fmt.Sprintf("Property %s does not have the expected []map[string]any format.", direction))
					continue
				}

				for ruleIndex, rule := range rules {
					value, exists := rule["referenced_security_groups"]
					if !exists {
						continue
					}

					references, valid := value.([]map[string]string)
					if !valid {
						addDiagnostic("GRAPH_RELATIONSHIP_PROPERTY_INVALID", resourceID,
							fmt.Sprintf("%s rule %d referenced_security_groups has an unexpected format.", direction, ruleIndex))
						continue
					}

					for _, reference := range references {
						groupID := strings.TrimSpace(reference["group_id"])
						if groupID == "" {
							addDiagnostic("GRAPH_RELATIONSHIP_REFERENCE_MISSING", resourceID,
								fmt.Sprintf("%s rule %d contains a security-group reference without a group ID.", direction, ruleIndex))
							continue
						}

						targetID := ensureReference(groupID, "aws.ec2.security_group", region)
						addEdge(source.ID, targetID, RelationshipSecurityGroupReference, Provenance{
							ResourceID: resourceID,
							Property:   direction,
							Attributes: map[string]any{
								"rule_index": ruleIndex,
								"group_id":   groupID,
								"group_name": strings.TrimSpace(reference["group_name"]),
								"user_id":    strings.TrimSpace(reference["user_id"]),
								"vpc_id":     strings.TrimSpace(reference["vpc_id"]),
							},
						})
					}
				}
			}
		}
	}

	buildAWSRouteTableRelationships(inv, g)

	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].Source != g.Edges[j].Source {
			return g.Edges[i].Source < g.Edges[j].Source
		}
		if g.Edges[i].Type != g.Edges[j].Type {
			return g.Edges[i].Type < g.Edges[j].Type
		}
		if g.Edges[i].Target != g.Edges[j].Target {
			return g.Edges[i].Target < g.Edges[j].Target
		}
		return g.Edges[i].ID < g.Edges[j].ID
	})
}
