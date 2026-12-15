package kubernetes

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func CollectServiceAccounts(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	accounts, err := client.Clientset.CoreV1().ServiceAccounts(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes ServiceAccounts: %w", err)
	}

	inv.ServiceAccounts = make([]ServiceAccount, 0, len(accounts.Items))
	for _, item := range accounts.Items {
		account := ServiceAccount{
			Name:                         item.Name,
			Namespace:                    item.Namespace,
			AutomountServiceAccountToken: item.AutomountServiceAccountToken,
		}

		for _, secret := range item.ImagePullSecrets {
			account.ImagePullSecrets = append(account.ImagePullSecrets, secret.Name)
		}

		inv.ServiceAccounts = append(inv.ServiceAccounts, account)
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}
