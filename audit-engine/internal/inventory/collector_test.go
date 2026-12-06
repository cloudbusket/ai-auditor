package inventory

import (
	"fmt"
	"strings"
	"testing"

	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func newFakeKubernetesClient() *k8sinventory.Client {
	clientset := fake.NewSimpleClientset()

	return &k8sinventory.Client{
		Clientset: clientset,
	}
}

func TestInitializeKubernetesCollectionStatus(t *testing.T) {
	inv := &k8sinventory.Inventory{}

	initializeKubernetesCollectionStatus(inv)

	expectedResources := []string{
		"nodes",
		"namespaces",
		"pods",
		"deployments",
		"services",
		"persistent_volumes",
		"storage_classes",
	}

	if len(inv.CollectionStatus) != len(expectedResources) {
		t.Fatalf(
			"expected %d collection statuses, got %d",
			len(expectedResources),
			len(inv.CollectionStatus),
		)
	}

	for _, resource := range expectedResources {
		result, ok := inv.CollectionStatus[resource]
		if !ok {
			t.Errorf("missing collection status for %q", resource)
			continue
		}

		if result.Status != k8sinventory.CollectionNotAttempted {
			t.Errorf(
				"expected %s status for %q, got %q",
				k8sinventory.CollectionNotAttempted,
				resource,
				result.Status,
			)
		}
	}
}

func TestCollectKubernetesResourcesSuccess(t *testing.T) {
	client := newFakeKubernetesClient()
	inv := &k8sinventory.Inventory{}

	initializeKubernetesCollectionStatus(inv)
	collectKubernetesResources(client, inv)

	for resource, result := range inv.CollectionStatus {
		if result.Status != k8sinventory.CollectionSuccess {
			t.Errorf(
				"expected %s for %q, got %q (error: %s)",
				k8sinventory.CollectionSuccess,
				resource,
				result.Status,
				result.Error,
			)
		}
	}

	if len(inv.CollectionErrors) != 0 {
		t.Errorf("expected no collection errors, got %v", inv.CollectionErrors)
	}
}

func TestCollectKubernetesResourcesPersistentVolumeFailureIsIndependent(t *testing.T) {
	client := newFakeKubernetesClient()

	client.Clientset.(*fake.Clientset).PrependReactor(
		"list",
		"persistentvolumes",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("simulated persistent volume API failure")
		},
	)

	inv := &k8sinventory.Inventory{}
	initializeKubernetesCollectionStatus(inv)

	collectKubernetesResources(client, inv)

	pv := inv.CollectionStatus["persistent_volumes"]
	if pv.Status != k8sinventory.CollectionFailed {
		t.Errorf("expected PV collection failure, got %q", pv.Status)
	}
	if !strings.Contains(pv.Error, "simulated persistent volume API failure") {
		t.Errorf("unexpected PV error: %q", pv.Error)
	}

	sc := inv.CollectionStatus["storage_classes"]
	if sc.Status != k8sinventory.CollectionSuccess {
		t.Errorf("expected StorageClass collection success, got %q", sc.Status)
	}

	if len(inv.CollectionErrors) != 1 {
		t.Errorf("expected one collection error, got %v", inv.CollectionErrors)
	}
}

func TestCollectKubernetesResourcesStorageClassFailureIsIndependent(t *testing.T) {
	client := newFakeKubernetesClient()

	client.Clientset.(*fake.Clientset).PrependReactor(
		"list",
		"storageclasses",
		func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("simulated storage class API failure")
		},
	)

	inv := &k8sinventory.Inventory{}
	initializeKubernetesCollectionStatus(inv)

	collectKubernetesResources(client, inv)

	pv := inv.CollectionStatus["persistent_volumes"]
	if pv.Status != k8sinventory.CollectionSuccess {
		t.Errorf("expected PV collection success, got %q", pv.Status)
	}

	sc := inv.CollectionStatus["storage_classes"]
	if sc.Status != k8sinventory.CollectionFailed {
		t.Errorf("expected StorageClass collection failure, got %q", sc.Status)
	}
	if !strings.Contains(sc.Error, "simulated storage class API failure") {
		t.Errorf("unexpected StorageClass error: %q", sc.Error)
	}

	if len(inv.CollectionErrors) != 1 {
		t.Errorf("expected one collection error, got %v", inv.CollectionErrors)
	}
}
