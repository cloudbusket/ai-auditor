package graph

import "github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"

type NodeState string

const (
	NodeObserved   NodeState = "observed"
	NodeReferenced NodeState = "referenced_only"
	NodeUnresolved NodeState = "unresolved"
)

type Resolution string

const (
	ResolutionResolved   Resolution = "resolved"
	ResolutionUnresolved Resolution = "unresolved"
	ResolutionAmbiguous  Resolution = "ambiguous"
)

type Relationship string

const (
	RelationshipInstanceSubnet         Relationship = "instance_to_subnet"
	RelationshipInstanceSecurityGroup  Relationship = "instance_to_security_group"
	RelationshipInstanceVolume         Relationship = "instance_to_volume"
	RelationshipSubnetRouteTable       Relationship = "subnet_to_route_table"
	RelationshipSubnetNetworkACL       Relationship = "subnet_to_network_acl"
	RelationshipSecurityGroupReference Relationship = "security_group_reference"
	RelationshipRouteInternetGateway   Relationship = "route_to_internet_gateway"
	RelationshipResourceVPC            Relationship = "resource_to_vpc"
)

type Node struct {
	ID         string         `json:"id"`
	ResourceID string         `json:"resource_id"`
	Name       string         `json:"name,omitempty"`
	Type       string         `json:"type"`
	Provider   cloud.Provider `json:"provider"`
	AccountID  string         `json:"account_id,omitempty"`
	Region     string         `json:"region,omitempty"`
	State      NodeState      `json:"state"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Provenance struct {
	ResourceID string         `json:"resource_id"`
	Property   string         `json:"property"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

type Edge struct {
	ID         string       `json:"id"`
	Source     string       `json:"source"`
	Target     string       `json:"target"`
	Type       Relationship `json:"type"`
	Resolution Resolution   `json:"resolution"`
	Provenance Provenance   `json:"provenance"`
}

type Diagnostic struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Resource string `json:"resource,omitempty"`
	Message  string `json:"message"`
}

type Graph struct {
	Provider    cloud.Provider   `json:"provider"`
	AccountID   string           `json:"account_id,omitempty"`
	Nodes       []Node           `json:"nodes"`
	Edges       []Edge           `json:"edges"`
	Diagnostics []Diagnostic     `json:"diagnostics"`
	Coverage    []cloud.Coverage `json:"coverage"`
}
