package graph

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func testAWSInventory() cloud.Inventory {
	return cloud.Inventory{
		Provider:  cloud.ProviderAWS,
		AccountID: "123456789012",
		Coverage: []cloud.Coverage{
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_instances",
				Status:   cloud.CoverageCompleted,
			},
			{
				Provider: cloud.ProviderAWS,
				Category: "ec2_subnets",
				Status:   cloud.CoverageCompleted,
			},
		},
	}
}

func testAWSResource(id, resourceType, region, vpcID string) cloud.Resource {
	return cloud.Resource{
		ID:       id,
		Name:     id + "-name",
		Type:     resourceType,
		Provider: cloud.ProviderAWS,
		Region:   region,
		Properties: map[string]any{
			"vpc_id": vpcID,
		},
	}
}

func TestBuildAWSObservedNodes(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
		testAWSResource("subnet-123", "aws.ec2.subnet", "eu-north-1", "vpc-123"),
		testAWSResource("sg-123", "aws.ec2.security_group", "eu-north-1", "vpc-123"),
		testAWSResource("rtb-123", "aws.ec2.route_table", "eu-north-1", "vpc-123"),
		testAWSResource("acl-123", "aws.ec2.network_acl", "eu-north-1", "vpc-123"),
	}

	g := BuildAWS(inv)

	if len(g.Nodes) != 6 {
		t.Fatalf("expected 5 observed nodes and 1 VPC reference, got %d", len(g.Nodes))
	}

	observed := 0
	referenced := 0

	for _, node := range g.Nodes {
		switch node.State {
		case NodeObserved:
			observed++
		case NodeReferenced:
			referenced++
		}
	}

	if observed != 5 {
		t.Errorf("expected 5 observed nodes, got %d", observed)
	}
	if referenced != 1 {
		t.Errorf("expected 1 reference-only VPC node, got %d", referenced)
	}
}

func TestBuildAWSDeduplicatesSharedVPCReferences(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
		testAWSResource("subnet-123", "aws.ec2.subnet", "eu-north-1", "vpc-123"),
		testAWSResource("sg-123", "aws.ec2.security_group", "eu-north-1", "vpc-123"),
	}

	g := BuildAWS(inv)

	vpcCount := 0
	for _, node := range g.Nodes {
		if node.Type == "aws.ec2.vpc" && node.ResourceID == "vpc-123" {
			vpcCount++
		}
	}

	if vpcCount != 1 {
		t.Fatalf("expected one shared VPC node, got %d", vpcCount)
	}

	if len(g.Diagnostics) != 0 {
		t.Errorf("expected no diagnostics for shared VPC references, got %+v", g.Diagnostics)
	}
}

func TestBuildAWSDuplicateResourceIdentity(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
	}

	g := BuildAWS(inv)

	if len(g.Diagnostics) != 1 {
		t.Fatalf("expected one duplicate identity diagnostic, got %d", len(g.Diagnostics))
	}

	if g.Diagnostics[0].Code != "GRAPH_DUPLICATE_RESOURCE_IDENTITY" {
		t.Errorf("unexpected diagnostic code: %q", g.Diagnostics[0].Code)
	}
}

func TestBuildAWSScopesIdentityByAccountAndRegion(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", ""),
		testAWSResource("i-123", "aws.ec2.instance", "ap-south-1", ""),
	}

	g := BuildAWS(inv)

	if len(g.Nodes) != 2 {
		t.Fatalf("expected two region-scoped nodes, got %d", len(g.Nodes))
	}

	if g.Nodes[0].ID == g.Nodes[1].ID {
		t.Error("resource identities must differ across regions")
	}

	for _, node := range g.Nodes {
		if node.AccountID != inv.AccountID {
			t.Errorf("unexpected account ID: %q", node.AccountID)
		}
	}
}

func TestBuildAWSDeterministicOutput(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
		testAWSResource("subnet-123", "aws.ec2.subnet", "eu-north-1", "vpc-123"),
	}

	first := BuildAWS(inv)
	second := BuildAWS(inv)

	if !reflect.DeepEqual(first, second) {
		t.Fatal("expected identical graph output for identical inventory")
	}
}

func TestBuildAWSRejectsNonAWSInventory(t *testing.T) {
	inv := testAWSInventory()
	inv.Provider = cloud.ProviderGCP

	g := BuildAWS(inv)

	if len(g.Nodes) != 0 {
		t.Errorf("expected no nodes for non-AWS inventory, got %d", len(g.Nodes))
	}

	if len(g.Diagnostics) != 1 {
		t.Fatalf("expected one unsupported-provider diagnostic, got %d", len(g.Diagnostics))
	}

	if g.Diagnostics[0].Code != "GRAPH_UNSUPPORTED_PROVIDER" {
		t.Errorf("unexpected diagnostic code: %q", g.Diagnostics[0].Code)
	}
}

func TestBuildAWSPreservesCoverage(t *testing.T) {
	inv := testAWSInventory()

	g := BuildAWS(inv)

	if !reflect.DeepEqual(g.Coverage, inv.Coverage) {
		t.Fatal("expected graph to preserve inventory coverage")
	}
}

func TestBuildAWSInstanceRelationships(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "i-123", Type: "aws.ec2.instance",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"vpc_id":    "vpc-123",
				"subnet_id": "subnet-123",
				"security_groups": []map[string]string{
					{"id": "sg-123", "name": "web"},
				},
			},
		},
		{
			ID: "subnet-123", Type: "aws.ec2.subnet",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{"vpc_id": "vpc-123"},
		},
		{
			ID: "sg-123", Type: "aws.ec2.security_group",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"vpc_id": "vpc-123",
				"ingress_rules": []map[string]any{
					{
						"protocol":  "tcp",
						"from_port": int32(443),
						"to_port":   int32(443),
						"referenced_security_groups": []map[string]string{
							{"group_id": "sg-456", "group_name": "backend"},
						},
					},
				},
			},
		},
		{
			ID: "acl-123", Type: "aws.ec2.network_acl",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"vpc_id": "vpc-123",
				"associations": []map[string]string{
					{"association_id": "aclassoc-123", "subnet_id": "subnet-123"},
				},
			},
		},
	}

	g := BuildAWS(inv)

	assertEdge := func(source, target string, relationship Relationship) Edge {
		t.Helper()
		for _, edge := range g.Edges {
			if edge.Source == source && edge.Target == target && edge.Type == relationship {
				return edge
			}
		}
		t.Fatalf("missing edge %s -> %s (%s)", source, target, relationship)
		return Edge{}
	}

	instanceID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.instance", "i-123")
	subnetID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.subnet", "subnet-123")
	sgID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.security_group", "sg-123")
	aclID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.network_acl", "acl-123")
	vpcID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.vpc", "vpc-123")
	referencedSGID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.security_group", "sg-456")

	instanceSubnet := assertEdge(instanceID, subnetID, RelationshipInstanceSubnet)
	if instanceSubnet.Provenance.Property != "subnet_id" {
		t.Errorf("unexpected subnet provenance: %+v", instanceSubnet.Provenance)
	}

	instanceSG := assertEdge(instanceID, sgID, RelationshipInstanceSecurityGroup)
	if instanceSG.Provenance.Attributes["group_id"] != "sg-123" {
		t.Errorf("missing security-group provenance: %+v", instanceSG.Provenance)
	}

	naclEdge := assertEdge(subnetID, aclID, RelationshipSubnetNetworkACL)
	if naclEdge.Provenance.Attributes["association_id"] != "aclassoc-123" {
		t.Errorf("missing NACL association provenance: %+v", naclEdge.Provenance)
	}

	sgReference := assertEdge(sgID, referencedSGID, RelationshipSecurityGroupReference)
	if sgReference.Provenance.Attributes["group_id"] != "sg-456" {
		t.Errorf("missing referenced security-group provenance: %+v", sgReference.Provenance)
	}

	for _, resourceID := range []string{instanceID, subnetID, sgID, aclID} {
		assertEdge(resourceID, vpcID, RelationshipResourceVPC)
	}

	foundReferenced := false
	for _, node := range g.Nodes {
		if node.ID == referencedSGID {
			foundReferenced = node.State == NodeReferenced
		}
	}
	if !foundReferenced {
		t.Fatal("expected uncollected referenced security group to be represented as reference-only")
	}
}

func TestBuildAWSEBSVolumeAttachmentRelationship(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		testAWSResource("i-ebs-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
		{
			ID: "vol-ebs-123", Type: "aws.ec2.volume",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"attachments": []map[string]any{
					{
						"instance_id":           "i-ebs-123",
						"volume_id":             "vol-ebs-123",
						"state":                 "attached",
						"device":                "/dev/sda1",
						"attach_time":           "2026-12-30T10:00:00Z",
						"delete_on_termination": nil,
					},
				},
			},
		},
		{
			ID: "snap-ebs-123", Type: "aws.ec2.snapshot",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{"volume_id": "vol-ebs-123"},
		},
	}

	g := BuildAWS(inv)

	instanceID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.instance", "i-ebs-123")
	volumeID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.volume", "vol-ebs-123")
	snapshotID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.snapshot", "snap-ebs-123")

	var foundEdge bool
	for _, edge := range g.Edges {
		if edge.Type != RelationshipInstanceVolume {
			continue
		}
		if edge.Source != instanceID || edge.Target != volumeID {
			t.Errorf("unexpected instance-to-volume edge endpoints: %+v", edge)
		}
		if edge.Resolution != ResolutionResolved {
			t.Errorf("attachment edge resolution = %q, want resolved", edge.Resolution)
		}
		if edge.Provenance.ResourceID != "vol-ebs-123" ||
			edge.Provenance.Property != "attachments" {
			t.Errorf("unexpected attachment provenance: %+v", edge.Provenance)
		}
		if edge.Provenance.Attributes["state"] != "attached" ||
			edge.Provenance.Attributes["device"] != "/dev/sda1" {
			t.Errorf("attachment evidence was not preserved: %+v", edge.Provenance.Attributes)
		}
		if value, exists := edge.Provenance.Attributes["delete_on_termination"]; !exists || value != nil {
			t.Errorf("delete_on_termination = %#v (present=%v), want unknown nil", value, exists)
		}
		foundEdge = true
	}
	if !foundEdge {
		t.Fatal("expected confirmed instance-to-volume relationship")
	}

	observed := map[string]bool{}
	for _, node := range g.Nodes {
		if node.State == NodeObserved {
			observed[node.ID] = true
		}
	}
	if !observed[volumeID] {
		t.Error("expected EBS volume to be an observed graph node")
	}
	if !observed[snapshotID] {
		t.Error("expected EBS snapshot to be an observed graph node")
	}

	for _, edge := range g.Edges {
		if edge.Source == snapshotID || edge.Target == snapshotID {
			t.Errorf("snapshot relationship was inferred without verified semantics: %+v", edge)
		}
	}
}

func TestBuildAWSUnconfirmedEBSAttachmentsDoNotCreateEdges(t *testing.T) {
	for _, state := range []string{"attaching", "detaching", "detached"} {
		t.Run(state, func(t *testing.T) {
			inv := testAWSInventory()
			inv.Resources = []cloud.Resource{
				testAWSResource("i-ebs-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
				{
					ID: "vol-ebs-123", Type: "aws.ec2.volume",
					Provider: cloud.ProviderAWS, Region: "eu-north-1",
					Properties: map[string]any{
						"attachments": []map[string]any{
							{
								"instance_id": "i-ebs-123",
								"volume_id":   "vol-ebs-123",
								"state":       state,
							},
						},
					},
				},
			}

			g := BuildAWS(inv)
			for _, edge := range g.Edges {
				if edge.Type == RelationshipInstanceVolume {
					t.Fatalf("state %q unexpectedly created a confirmed attachment edge: %+v", state, edge)
				}
			}
		})
	}
}

func TestBuildAWSUnobservedEBSAttachmentInstanceDoesNotCreateEdge(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "vol-ebs-123", Type: "aws.ec2.volume",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"attachments": []map[string]any{
					{
						"instance_id": "i-not-discovered",
						"volume_id":   "vol-ebs-123",
						"state":       "attached",
					},
				},
			},
		},
	}

	g := BuildAWS(inv)

	for _, edge := range g.Edges {
		if edge.Type == RelationshipInstanceVolume {
			t.Fatalf("unobserved instance unexpectedly created an attachment edge: %+v", edge)
		}
	}

	foundDiagnostic := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_RELATIONSHIP_INSTANCE_NOT_OBSERVED" {
			foundDiagnostic = true
			break
		}
	}
	if !foundDiagnostic {
		t.Fatal("expected diagnostic for attachment to an unobserved instance")
	}
}

func TestBuildAWSMalformedEBSAttachmentsFailClosed(t *testing.T) {
	tests := []struct {
		name           string
		attachment     map[string]any
		wantDiagnostic bool
	}{
		{
			name: "missing state",
			attachment: map[string]any{
				"instance_id": "i-ebs-123",
				"volume_id":   "vol-ebs-123",
			},
			wantDiagnostic: true,
		},
		{
			name: "invalid state type",
			attachment: map[string]any{
				"state":       123,
				"instance_id": "i-ebs-123",
				"volume_id":   "vol-ebs-123",
			},
			wantDiagnostic: true,
		},
		{
			name: "attached without instance ID",
			attachment: map[string]any{
				"state":     "attached",
				"volume_id": "vol-ebs-123",
			},
			wantDiagnostic: true,
		},
		{
			name: "invalid delete on termination",
			attachment: map[string]any{
				"state":                 "attached",
				"instance_id":           "i-ebs-123",
				"volume_id":             "vol-ebs-123",
				"delete_on_termination": "false",
			},
			wantDiagnostic: true,
		},
		{
			name: "transitional state without instance fields",
			attachment: map[string]any{
				"state": "attaching",
			},
			wantDiagnostic: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inv := testAWSInventory()
			inv.Resources = []cloud.Resource{
				testAWSResource("i-ebs-123", "aws.ec2.instance", "eu-north-1", "vpc-123"),
				{
					ID:       "vol-ebs-123",
					Type:     "aws.ec2.volume",
					Provider: cloud.ProviderAWS,
					Region:   "eu-north-1",
					Properties: map[string]any{
						"attachments": []map[string]any{tt.attachment},
					},
				},
			}

			g := BuildAWS(inv)

			for _, edge := range g.Edges {
				if edge.Type == RelationshipInstanceVolume {
					t.Fatalf("malformed or transitional attachment unexpectedly created an edge: %+v", edge)
				}
			}

			foundDiagnostic := false
			for _, diagnostic := range g.Diagnostics {
				if diagnostic.Code == "GRAPH_RELATIONSHIP_ATTACHMENT_INVALID" {
					foundDiagnostic = true
					break
				}
			}

			if foundDiagnostic != tt.wantDiagnostic {
				t.Errorf("attachment diagnostic present = %v, want %v; diagnostics: %+v",
					foundDiagnostic, tt.wantDiagnostic, g.Diagnostics)
			}
		})
	}
}

func TestBuildAWSDuplicateResourceDoesNotCreateConflictingRelationships(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "i-123", Type: "aws.ec2.instance",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"subnet_id": "subnet-first",
			},
		},
		{
			ID: "i-123", Type: "aws.ec2.instance",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"subnet_id": "subnet-conflicting",
			},
		},
		{
			ID: "subnet-first", Type: "aws.ec2.subnet",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{},
		},
		{
			ID: "subnet-conflicting", Type: "aws.ec2.subnet",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{},
		},
	}

	g := BuildAWS(inv)

	instanceID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.instance", "i-123")
	firstSubnetID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.subnet", "subnet-first")
	conflictingSubnetID := makeNodeID(cloud.ProviderAWS, inv.AccountID, "eu-north-1", "aws.ec2.subnet", "subnet-conflicting")

	firstEdgeFound := false
	conflictingEdgeFound := false
	for _, edge := range g.Edges {
		if edge.Type != RelationshipInstanceSubnet || edge.Source != instanceID {
			continue
		}
		if edge.Target == firstSubnetID {
			firstEdgeFound = true
		}
		if edge.Target == conflictingSubnetID {
			conflictingEdgeFound = true
		}
	}

	if !firstEdgeFound {
		t.Error("expected relationship from the first accepted instance entry")
	}
	if conflictingEdgeFound {
		t.Error("duplicate instance entry must not create a conflicting subnet relationship")
	}

	duplicateDiagnostics := 0
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_DUPLICATE_RESOURCE_IDENTITY" {
			duplicateDiagnostics++
		}
	}
	if duplicateDiagnostics != 1 {
		t.Errorf("expected one duplicate identity diagnostic, got %d", duplicateDiagnostics)
	}
}

func TestBuildAWSInvalidRelationshipProperty(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "i-123", Type: "aws.ec2.instance",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"subnet_id": 12345,
			},
		},
	}

	g := BuildAWS(inv)

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_RELATIONSHIP_PROPERTY_INVALID" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected invalid relationship property diagnostic")
	}

	if len(g.Edges) != 0 {
		t.Fatalf("expected no edges for malformed relationship data, got %d", len(g.Edges))
	}
}

func TestBuildAWSPreservesDistinctSecurityGroupRuleEvidence(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "sg-source", Type: "aws.ec2.security_group",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"ingress_rules": []map[string]any{
					{
						"protocol":  "tcp",
						"from_port": int32(443),
						"to_port":   int32(443),
						"referenced_security_groups": []map[string]string{
							{"group_id": "sg-target"},
						},
					},
					{
						"protocol":  "tcp",
						"from_port": int32(8443),
						"to_port":   int32(8443),
						"referenced_security_groups": []map[string]string{
							{"group_id": "sg-target"},
						},
					},
				},
			},
		},
	}

	g := BuildAWS(inv)

	var matching []Edge
	for _, edge := range g.Edges {
		if edge.Type == RelationshipSecurityGroupReference &&
			edge.Provenance.ResourceID == "sg-source" {
			matching = append(matching, edge)
		}
	}

	if len(matching) != 2 {
		t.Fatalf("expected two distinct security-group reference edges, got %d", len(matching))
	}

	if matching[0].ID == matching[1].ID {
		t.Fatal("distinct rule references must have distinct edge identities")
	}

	if matching[0].Provenance.Attributes["rule_index"] == matching[1].Provenance.Attributes["rule_index"] {
		t.Fatal("expected separate rule indexes in relationship provenance")
	}
}

func TestBuildAWSRelationshipResolutionReflectsDiscoveryState(t *testing.T) {
	inv := testAWSInventory()
	inv.Resources = []cloud.Resource{
		{
			ID: "i-123", Type: "aws.ec2.instance",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
			Properties: map[string]any{
				"subnet_id": "subnet-observed",
				"security_groups": []map[string]string{
					{"id": "sg-not-collected", "name": "uncollected"},
				},
			},
		},
		{
			ID: "subnet-observed", Type: "aws.ec2.subnet",
			Provider: cloud.ProviderAWS, Region: "eu-north-1",
		},
	}

	g := BuildAWS(inv)

	for _, edge := range g.Edges {
		switch edge.Type {
		case RelationshipInstanceSubnet:
			if edge.Resolution != ResolutionResolved {
				t.Errorf("observed subnet relationship should be resolved, got %q", edge.Resolution)
			}
		case RelationshipInstanceSecurityGroup:
			if edge.Resolution != ResolutionUnresolved {
				t.Errorf("uncollected security group relationship should be unresolved, got %q", edge.Resolution)
			}
		}
	}
}

func testAWSRouteTableInventory() cloud.Inventory {
	inv := testAWSInventory()
	inv.Coverage = append(inv.Coverage, cloud.Coverage{
		Provider: cloud.ProviderAWS,
		Category: "ec2_route_tables",
		Status:   cloud.CoverageCompleted,
	})
	return inv
}

func findSubnetRouteTableEdge(g Graph) (Edge, bool) {
	for _, edge := range g.Edges {
		if edge.Type == RelationshipSubnetRouteTable {
			return edge, true
		}
	}
	return Edge{}, false
}

func TestBuildAWSExplicitRouteTableAssociationTakesPrecedence(t *testing.T) {
	inv := testAWSRouteTableInventory()

	subnet := testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1")
	inv.Resources = append(inv.Resources, subnet)

	explicit := testAWSResource("rtb-explicit", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	explicit.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-explicit",
			"subnet_id":      "subnet-1",
			"main":           false,
			"state":          "associated",
		},
	}

	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}

	inv.Resources = append(inv.Resources, explicit, main)

	g := BuildAWS(inv)
	edge, ok := findSubnetRouteTableEdge(g)
	if !ok {
		t.Fatal("expected an effective subnet-to-route-table edge")
	}

	if !strings.Contains(edge.Target, "rtb-explicit") {
		t.Fatalf("expected explicit route table target, got %q", edge.Target)
	}
	if edge.Resolution != ResolutionResolved {
		t.Errorf("expected resolved edge, got %q", edge.Resolution)
	}
	if edge.Provenance.Attributes["selection"] != "explicit" {
		t.Errorf("expected explicit selection provenance, got %#v", edge.Provenance.Attributes)
	}
	if edge.Provenance.Attributes["association_id"] != "rtbassoc-explicit" {
		t.Errorf("unexpected association ID: %#v", edge.Provenance.Attributes)
	}
}

func TestBuildAWSMainRouteTableFallbackPreservesAssociation(t *testing.T) {
	inv := testAWSRouteTableInventory()

	subnet := testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1")
	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}
	inv.Resources = append(inv.Resources, subnet, main)

	g := BuildAWS(inv)
	edge, ok := findSubnetRouteTableEdge(g)
	if !ok {
		t.Fatal("expected main route-table fallback edge")
	}

	attrs := edge.Provenance.Attributes
	if attrs["selection"] != "vpc_main" {
		t.Errorf("expected vpc_main selection, got %#v", attrs["selection"])
	}
	if attrs["association_id"] != "rtbassoc-main" {
		t.Errorf("unexpected association ID: %#v", attrs["association_id"])
	}
	if attrs["subnet_id"] != "" {
		t.Errorf("main association's actual subnet_id must remain empty, got %#v", attrs["subnet_id"])
	}
	if attrs["effective_subnet_id"] != "subnet-1" {
		t.Errorf("expected effective subnet ID subnet-1, got %#v", attrs["effective_subnet_id"])
	}
	if attrs["main"] != true {
		t.Errorf("expected main=true provenance, got %#v", attrs["main"])
	}
}

func TestBuildAWSAmbiguousExplicitRouteTableAssociations(t *testing.T) {
	inv := testAWSRouteTableInventory()

	subnet := testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1")

	first := testAWSResource("rtb-first", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	first.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-first",
			"subnet_id":      "subnet-1",
			"main":           false,
			"state":          "associated",
		},
	}

	second := testAWSResource("rtb-second", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	second.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-second",
			"subnet_id":      "subnet-1",
			"main":           false,
			"state":          "associated",
		},
	}

	inv.Resources = append(inv.Resources, subnet, first, second)

	g := BuildAWS(inv)
	if _, ok := findSubnetRouteTableEdge(g); ok {
		t.Fatal("ambiguous explicit associations must not produce an effective route-table edge")
	}

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_ROUTE_TABLE_ASSOCIATION_AMBIGUOUS" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected ambiguous route-table association diagnostic")
	}
}

func TestBuildAWSIncompleteRouteTableCoverageDoesNotInferRelationship(t *testing.T) {
	inv := testAWSRouteTableInventory()

	for i := range inv.Coverage {
		if inv.Coverage[i].Category == "ec2_route_tables" {
			inv.Coverage[i].Status = cloud.CoveragePartial
		}
	}

	subnet := testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1")
	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}

	inv.Resources = append(inv.Resources, subnet, main)

	g := BuildAWS(inv)
	if _, ok := findSubnetRouteTableEdge(g); ok {
		t.Fatal("incomplete route-table coverage must not produce an inferred effective relationship")
	}

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_ROUTE_TABLE_COVERAGE_INCOMPLETE" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected incomplete route-table coverage diagnostic")
	}
}

func TestBuildAWSPendingExplicitRouteTableAssociationBlocksFallback(t *testing.T) {
	inv := testAWSRouteTableInventory()

	subnet := testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1")

	explicit := testAWSResource("rtb-explicit", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	explicit.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-explicit",
			"subnet_id":      "subnet-1",
			"main":           false,
			"state":          "associating",
		},
	}

	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}

	inv.Resources = append(inv.Resources, subnet, explicit, main)

	g := BuildAWS(inv)
	if _, ok := findSubnetRouteTableEdge(g); ok {
		t.Fatal("pending explicit association must not produce an effective route-table edge or fall back to main")
	}

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_ROUTE_TABLE_ASSOCIATION_NOT_ACTIVE" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected diagnostic for pending explicit route-table association")
	}
}

func TestBuildAWSMissingRouteTableAssociationsDoesNotInferMainFallback(t *testing.T) {
	inv := testAWSRouteTableInventory()
	inv.Resources = append(inv.Resources,
		testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1"),
		testAWSResource("rtb-missing", "aws.ec2.route_table", "eu-north-1", "vpc-1"),
	)

	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}
	inv.Resources = append(inv.Resources, main)

	g := BuildAWS(inv)

	if _, ok := findSubnetRouteTableEdge(g); ok {
		t.Fatal("expected no route-table edge when matching route-table association data is missing")
	}

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_ROUTE_TABLE_ASSOCIATIONS_MISSING" &&
			diagnostic.Resource == "rtb-missing" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected missing route-table associations diagnostic")
	}
}

func TestBuildAWSMalformedRouteTableAssociationDoesNotInferMainFallback(t *testing.T) {
	inv := testAWSRouteTableInventory()
	inv.Resources = append(inv.Resources,
		testAWSResource("subnet-1", "aws.ec2.subnet", "eu-north-1", "vpc-1"),
	)

	malformed := testAWSResource("rtb-malformed", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	malformed.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-malformed",
			"subnet_id":      "subnet-1",
			// The required main flag is deliberately missing.
			"state": "associated",
		},
	}

	main := testAWSResource("rtb-main", "aws.ec2.route_table", "eu-north-1", "vpc-1")
	main.Properties["associations"] = []map[string]any{
		{
			"association_id": "rtbassoc-main",
			"subnet_id":      "",
			"main":           true,
			"state":          "associated",
		},
	}
	inv.Resources = append(inv.Resources, malformed, main)

	g := BuildAWS(inv)

	if _, ok := findSubnetRouteTableEdge(g); ok {
		t.Fatal("expected no route-table edge when matching association data is malformed")
	}

	found := false
	for _, diagnostic := range g.Diagnostics {
		if diagnostic.Code == "GRAPH_ROUTE_TABLE_ASSOCIATION_INVALID" &&
			diagnostic.Resource == "rtb-malformed" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected malformed route-table association diagnostic")
	}
}
