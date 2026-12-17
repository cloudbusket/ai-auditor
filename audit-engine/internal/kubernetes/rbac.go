package kubernetes

import (
	"context"
	"fmt"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func copyRBACMetadata(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	copied := make(map[string]string, len(values))
	for key, value := range values {
		copied[key] = value
	}
	return copied
}

func CollectRoles(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	roles, err := client.Clientset.RbacV1().Roles(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes Roles: %w", err)
	}

	inv.Roles = make([]Role, 0, len(roles.Items))
	for _, item := range roles.Items {
		inv.Roles = append(inv.Roles, Role{
			Name:              item.Name,
			Namespace:         item.Namespace,
			Rules:             convertRBACPolicyRules(item.Rules),
			Labels:            copyRBACMetadata(item.Labels),
			Annotations:       copyRBACMetadata(item.Annotations),
			MetadataCollected: true,
		})
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}

func CollectClusterRoles(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	roles, err := client.Clientset.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes ClusterRoles: %w", err)
	}

	inv.ClusterRoles = make([]ClusterRole, 0, len(roles.Items))
	for _, item := range roles.Items {
		inv.ClusterRoles = append(inv.ClusterRoles, ClusterRole{
			Name:              item.Name,
			Rules:             convertRBACPolicyRules(item.Rules),
			Labels:            copyRBACMetadata(item.Labels),
			Annotations:       copyRBACMetadata(item.Annotations),
			MetadataCollected: true,
		})
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}

func CollectRoleBindings(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	bindings, err := client.Clientset.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes RoleBindings: %w", err)
	}

	inv.RoleBindings = make([]RoleBinding, 0, len(bindings.Items))
	for _, item := range bindings.Items {
		inv.RoleBindings = append(inv.RoleBindings, RoleBinding{
			Name:              item.Name,
			Namespace:         item.Namespace,
			RoleRef:           convertRBACRoleRef(item.RoleRef),
			Subjects:          convertRBACSubjects(item.Subjects),
			Labels:            copyRBACMetadata(item.Labels),
			Annotations:       copyRBACMetadata(item.Annotations),
			MetadataCollected: true,
		})
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}

func CollectClusterRoleBindings(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	bindings, err := client.Clientset.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes ClusterRoleBindings: %w", err)
	}

	inv.ClusterRoleBindings = make([]ClusterRoleBinding, 0, len(bindings.Items))
	for _, item := range bindings.Items {
		inv.ClusterRoleBindings = append(inv.ClusterRoleBindings, ClusterRoleBinding{
			Name:              item.Name,
			RoleRef:           convertRBACRoleRef(item.RoleRef),
			Subjects:          convertRBACSubjects(item.Subjects),
			Labels:            copyRBACMetadata(item.Labels),
			Annotations:       copyRBACMetadata(item.Annotations),
			MetadataCollected: true,
		})
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}

func convertRBACPolicyRules(rules []rbacv1.PolicyRule) []RBACPolicyRule {
	result := make([]RBACPolicyRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, RBACPolicyRule{
			Verbs:           append([]string(nil), rule.Verbs...),
			APIGroups:       append([]string(nil), rule.APIGroups...),
			Resources:       append([]string(nil), rule.Resources...),
			ResourceNames:   append([]string(nil), rule.ResourceNames...),
			NonResourceURLs: append([]string(nil), rule.NonResourceURLs...),
		})
	}
	return result
}

func convertRBACRoleRef(ref rbacv1.RoleRef) RBACRoleRef {
	return RBACRoleRef{
		APIGroup: ref.APIGroup,
		Kind:     ref.Kind,
		Name:     ref.Name,
	}
}

func convertRBACSubjects(subjects []rbacv1.Subject) []RBACSubject {
	result := make([]RBACSubject, 0, len(subjects))
	for _, subject := range subjects {
		result = append(result, RBACSubject{
			Kind:      subject.Kind,
			APIGroup:  subject.APIGroup,
			Name:      subject.Name,
			Namespace: subject.Namespace,
		})
	}
	return result
}
