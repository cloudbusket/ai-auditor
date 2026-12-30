package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

// BuildAWS builds a resource graph from the AWS inventory.
//
// It preserves the distinction between resources actually discovered and
// resources that are only referenced by another discovered resource.
// It does not infer security posture or create security findings.
func BuildAWS(inv cloud.Inventory) Graph {
	g := Graph{
		Provider:    inv.Provider,
		AccountID:   inv.AccountID,
		Nodes:       []Node{},
		Edges:       []Edge{},
		Diagnostics: []Diagnostic{},
		Coverage:    append([]cloud.Coverage(nil), inv.Coverage...),
	}

	if inv.Provider != cloud.ProviderAWS {
		g.Diagnostics = append(g.Diagnostics, Diagnostic{
			Code:     "GRAPH_UNSUPPORTED_PROVIDER",
			Severity: "warning",
			Message:  "AWS graph construction was requested for a non-AWS inventory.",
		})
		return g
	}

	// Index nodes by their complete scoped identity. AWS resource IDs alone
	// are insufficient when inventories eventually span accounts and regions.
	nodesByIdentity := make(map[string]Node)
	acceptedResources := make([]cloud.Resource, 0, len(inv.Resources))

	addNode := func(node Node) bool {
		key := nodeIdentityKey(
			node.Provider,
			node.AccountID,
			node.Region,
			node.Type,
			node.ResourceID,
		)

		if _, exists := nodesByIdentity[key]; exists {
			g.Diagnostics = append(g.Diagnostics, Diagnostic{
				Code:     "GRAPH_DUPLICATE_RESOURCE_IDENTITY",
				Severity: "warning",
				Resource: node.ResourceID,
				Message: fmt.Sprintf(
					"More than one inventory entry has the same scoped identity for resource type %q.",
					node.Type,
				),
			})
			return false
		}

		nodesByIdentity[key] = node
		g.Nodes = append(g.Nodes, node)
		return true
	}

	// First add resources that were actually discovered.
	for _, resource := range inv.Resources {
		if !isAWSGraphResourceType(resource.Type) {
			continue
		}

		resourceID := strings.TrimSpace(resource.ID)
		if resourceID == "" {
			g.Diagnostics = append(g.Diagnostics, Diagnostic{
				Code:     "GRAPH_RESOURCE_ID_MISSING",
				Severity: "warning",
				Message: fmt.Sprintf(
					"An inventory resource of type %q has no resource ID and was excluded from the graph.",
					resource.Type,
				),
			})
			continue
		}

		if resource.Provider != "" && resource.Provider != cloud.ProviderAWS {
			g.Diagnostics = append(g.Diagnostics, Diagnostic{
				Code:     "GRAPH_RESOURCE_PROVIDER_MISMATCH",
				Severity: "warning",
				Resource: resourceID,
				Message: fmt.Sprintf(
					"Resource %q declares provider %q inside an AWS inventory.",
					resourceID,
					resource.Provider,
				),
			})
			continue
		}

		accountID := strings.TrimSpace(inv.AccountID)
		region := strings.TrimSpace(resource.Region)

		node := Node{
			ID:         makeNodeID(cloud.ProviderAWS, accountID, region, resource.Type, resourceID),
			ResourceID: resourceID,
			Name:       strings.TrimSpace(resource.Name),
			Type:       resource.Type,
			Provider:   cloud.ProviderAWS,
			AccountID:  accountID,
			Region:     region,
			State:      NodeObserved,
			Properties: cloneProperties(resource.Properties),
		}

		if addNode(node) {
			acceptedResources = append(acceptedResources, resource)
		}
	}

	// Add VPCs as reference-only nodes. The current collector records VPC IDs
	// on several resources but does not collect complete VPC resource details.
	// These nodes therefore carry identity only, not invented VPC properties.
	for _, resource := range acceptedResources {
		if !isAWSGraphResourceType(resource.Type) {
			continue
		}

		vpcID := propertyString(resource.Properties, "vpc_id")
		if vpcID == "" {
			continue
		}

		resourceID := strings.TrimSpace(resource.ID)
		if resourceID == "" {
			continue
		}

		if resource.Provider != "" && resource.Provider != cloud.ProviderAWS {
			continue
		}

		accountID := strings.TrimSpace(inv.AccountID)
		region := strings.TrimSpace(resource.Region)

		vpcKey := nodeIdentityKey(
			cloud.ProviderAWS,
			accountID,
			region,
			"aws.ec2.vpc",
			vpcID,
		)
		if _, exists := nodesByIdentity[vpcKey]; exists {
			continue
		}

		vpcNode := Node{
			ID:         makeNodeID(cloud.ProviderAWS, accountID, region, "aws.ec2.vpc", vpcID),
			ResourceID: vpcID,
			Type:       "aws.ec2.vpc",
			Provider:   cloud.ProviderAWS,
			AccountID:  accountID,
			Region:     region,
			State:      NodeReferenced,
		}

		addNode(vpcNode)
	}

	graphInventory := inv
	graphInventory.Resources = acceptedResources
	buildAWSRelationships(graphInventory, &g)

	sort.Slice(g.Nodes, func(i, j int) bool {
		return g.Nodes[i].ID < g.Nodes[j].ID
	})

	sort.Slice(g.Diagnostics, func(i, j int) bool {
		if g.Diagnostics[i].Code != g.Diagnostics[j].Code {
			return g.Diagnostics[i].Code < g.Diagnostics[j].Code
		}
		if g.Diagnostics[i].Resource != g.Diagnostics[j].Resource {
			return g.Diagnostics[i].Resource < g.Diagnostics[j].Resource
		}
		return g.Diagnostics[i].Message < g.Diagnostics[j].Message
	})

	return g
}

func isAWSGraphResourceType(resourceType string) bool {
	switch resourceType {
	case "aws.ec2.instance",
		"aws.ec2.subnet",
		"aws.ec2.security_group",
		"aws.ec2.route_table",
		"aws.ec2.network_acl",
		"aws.ec2.volume",
		"aws.ec2.snapshot":
		return true
	default:
		return false
	}
}

func makeNodeID(
	provider cloud.Provider,
	accountID string,
	region string,
	resourceType string,
	resourceID string,
) string {
	return fmt.Sprintf(
		"%s:%s:%s:%s:%s",
		provider,
		accountID,
		region,
		resourceType,
		resourceID,
	)
}

func nodeIdentityKey(
	provider cloud.Provider,
	accountID string,
	region string,
	resourceType string,
	resourceID string,
) string {
	return makeNodeID(provider, accountID, region, resourceType, resourceID)
}

func propertyString(properties map[string]any, key string) string {
	if properties == nil {
		return ""
	}

	value, exists := properties[key]
	if !exists || value == nil {
		return ""
	}

	text, ok := value.(string)
	if !ok {
		return ""
	}

	return strings.TrimSpace(text)
}

func cloneProperties(properties map[string]any) map[string]any {
	if properties == nil {
		return nil
	}

	cloned := make(map[string]any, len(properties))
	for key, value := range properties {
		cloned[key] = value
	}

	return cloned
}
