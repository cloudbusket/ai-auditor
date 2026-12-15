package inventory

import (
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/docker"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

func Collect() (*Inventory, error) {
	inv := &Inventory{}

	collectors := []func(*Inventory) error{
		collectHostname,
		collectCloud,
		collectOS,
		collectKernel,
		collectCPU,
		collectMemory,
		collectDisk,
		collectNetwork,
		collectListeningPorts,
		collectServices,
		collectVirtualization,
	}

	for _, c := range collectors {
		if err := c(inv); err != nil {
			return nil, err
		}
	}

	// Docker is optional.
	if d, err := docker.Collect(); err == nil {
		inv.Docker = d
	}

	// Kubernetes is optional. An absent configuration or unreachable
	// cluster must not prevent the host audit from completing.
	client, k8sInv, err := k8sinventory.NewClient()

	if k8sInv == nil {
		k8sInv = &k8sinventory.Inventory{}
	}
	inv.Kubernetes = k8sInv

	initializeKubernetesCollectionStatus(k8sInv)

	if err != nil {
		k8sInv.CollectionErrors = append(k8sInv.CollectionErrors, err.Error())
		return inv, nil
	}

	if client == nil || !k8sInv.Connected {
		return inv, nil
	}

	collectKubernetesResources(client, k8sInv)

	return inv, nil
}

func initializeKubernetesCollectionStatus(inv *k8sinventory.Inventory) {
	resources := []string{
		"nodes",
		"namespaces",
		"service_accounts",
		"pods",
		"deployments",
		"services",
		"persistent_volumes",
		"storage_classes",
		"roles",
		"cluster_roles",
		"role_bindings",
		"cluster_role_bindings",
	}

	inv.CollectionStatus = make(map[string]k8sinventory.CollectionResult, len(resources))

	for _, resource := range resources {
		inv.CollectionStatus[resource] = k8sinventory.CollectionResult{
			Status: k8sinventory.CollectionNotAttempted,
		}
	}
}

func collectKubernetesResources(client *k8sinventory.Client, inv *k8sinventory.Inventory) {
	type namedCollector struct {
		resource string
		collect  func(*k8sinventory.Client, *k8sinventory.Inventory) error
	}

	collectors := []namedCollector{
		{"nodes", k8sinventory.CollectNodes},
		{"namespaces", k8sinventory.CollectNamespaces},
		{"service_accounts", k8sinventory.CollectServiceAccounts},
		{"pods", k8sinventory.CollectPods},
		{"deployments", k8sinventory.CollectDeployments},
		{"services", k8sinventory.CollectServices},
		{"persistent_volumes", k8sinventory.CollectPersistentVolumes},
		{"storage_classes", k8sinventory.CollectStorageClasses},
		{"roles", k8sinventory.CollectRoles},
		{"cluster_roles", k8sinventory.CollectClusterRoles},
		{"role_bindings", k8sinventory.CollectRoleBindings},
		{"cluster_role_bindings", k8sinventory.CollectClusterRoleBindings},
	}

	if inv.CollectionStatus == nil {
		initializeKubernetesCollectionStatus(inv)
	}

	for _, collector := range collectors {
		collectErr := collector.collect(client, inv)

		result := k8sinventory.CollectionResult{
			Status: k8sinventory.CollectionSuccess,
		}

		if collectErr != nil {
			result.Status = k8sinventory.CollectionFailed
			result.Error = collectErr.Error()
			inv.CollectionErrors = append(inv.CollectionErrors, collectErr.Error())
		}

		inv.CollectionStatus[collector.resource] = result
	}
}
