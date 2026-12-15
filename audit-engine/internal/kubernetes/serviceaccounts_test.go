package kubernetes

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCollectServiceAccounts(t *testing.T) {
	automountTrue := true
	automountFalse := false

	clientset := fake.NewSimpleClientset(
		&corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "app-runtime",
				Namespace: "production",
			},
			AutomountServiceAccountToken: &automountFalse,
			ImagePullSecrets: []corev1.LocalObjectReference{
				{Name: "registry-credentials"},
			},
		},
		&corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "app-worker",
				Namespace: "staging",
			},
			AutomountServiceAccountToken: &automountTrue,
		},
		&corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "default",
				Namespace: "production",
			},
		},
	)

	inv := &Inventory{}
	if err := CollectServiceAccounts(&Client{Clientset: clientset}, inv); err != nil {
		t.Fatalf("CollectServiceAccounts returned an error: %v", err)
	}

	if len(inv.ServiceAccounts) != 3 {
		t.Fatalf("expected 3 ServiceAccounts, got %d", len(inv.ServiceAccounts))
	}

	accounts := make(map[string]ServiceAccount, len(inv.ServiceAccounts))
	for _, account := range inv.ServiceAccounts {
		accounts[account.Namespace+"/"+account.Name] = account
	}

	disabled := accounts["production/app-runtime"]
	if disabled.AutomountServiceAccountToken == nil || *disabled.AutomountServiceAccountToken {
		t.Errorf("expected app-runtime automount to be explicitly false, got %+v", disabled.AutomountServiceAccountToken)
	}
	if len(disabled.ImagePullSecrets) != 1 || disabled.ImagePullSecrets[0] != "registry-credentials" {
		t.Errorf("unexpected image pull secrets: %+v", disabled.ImagePullSecrets)
	}

	enabled := accounts["staging/app-worker"]
	if enabled.AutomountServiceAccountToken == nil || !*enabled.AutomountServiceAccountToken {
		t.Errorf("expected app-worker automount to be explicitly true, got %+v", enabled.AutomountServiceAccountToken)
	}

	unset := accounts["production/default"]
	if unset.AutomountServiceAccountToken != nil {
		t.Errorf("expected default automount to remain unset, got %v", *unset.AutomountServiceAccountToken)
	}
}

func TestCollectServiceAccountsRejectsInvalidInputs(t *testing.T) {
	if err := CollectServiceAccounts(nil, &Inventory{}); err == nil {
		t.Fatal("expected error for nil client")
	}
	if err := CollectServiceAccounts(&Client{}, &Inventory{}); err == nil {
		t.Fatal("expected error for nil clientset")
	}
	if err := CollectServiceAccounts(&Client{Clientset: fake.NewSimpleClientset()}, nil); err == nil {
		t.Fatal("expected error for nil inventory")
	}
}
