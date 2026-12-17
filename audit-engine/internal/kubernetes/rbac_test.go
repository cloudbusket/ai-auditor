package kubernetes

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCollectRoles(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "app-reader",
				Namespace:   "production",
				Labels:      map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
				Annotations: map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true"},
			},
			Rules: []rbacv1.PolicyRule{
				{
					Verbs:         []string{"get", "list"},
					APIGroups:     []string{""},
					Resources:     []string{"pods"},
					ResourceNames: []string{"web-1"},
				},
			},
		},
	)

	inv := &Inventory{}
	if err := CollectRoles(&Client{Clientset: clientset}, inv); err != nil {
		t.Fatalf("CollectRoles returned an error: %v", err)
	}

	if len(inv.Roles) != 1 {
		t.Fatalf("expected 1 Role, got %d", len(inv.Roles))
	}

	role := inv.Roles[0]
	if role.Name != "app-reader" || role.Namespace != "production" {
		t.Fatalf("unexpected Role identity: %+v", role)
	}
	if !role.MetadataCollected || role.Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" || role.Annotations["rbac.authorization.kubernetes.io/autoupdate"] != "true" {
		t.Fatalf("Role metadata was not preserved: %+v", role)
	}
	if len(role.Rules) != 1 {
		t.Fatalf("expected 1 policy rule, got %d", len(role.Rules))
	}

	rule := role.Rules[0]
	if len(rule.Verbs) != 2 || rule.Verbs[0] != "get" || rule.Verbs[1] != "list" {
		t.Errorf("unexpected verbs: %+v", rule.Verbs)
	}
	if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" {
		t.Errorf("unexpected API groups: %+v", rule.APIGroups)
	}
	if len(rule.Resources) != 1 || rule.Resources[0] != "pods" {
		t.Errorf("unexpected resources: %+v", rule.Resources)
	}
	if len(rule.ResourceNames) != 1 || rule.ResourceNames[0] != "web-1" {
		t.Errorf("unexpected resource names: %+v", rule.ResourceNames)
	}
}

func TestCollectClusterRoles(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "wildcard-reader", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}},
			Rules: []rbacv1.PolicyRule{
				{
					Verbs:           []string{"*"},
					APIGroups:       []string{"*"},
					Resources:       []string{"*"},
					NonResourceURLs: []string{"/metrics", "/healthz"},
				},
			},
		},
	)

	inv := &Inventory{}
	if err := CollectClusterRoles(&Client{Clientset: clientset}, inv); err != nil {
		t.Fatalf("CollectClusterRoles returned an error: %v", err)
	}

	if len(inv.ClusterRoles) != 1 {
		t.Fatalf("expected 1 ClusterRole, got %d", len(inv.ClusterRoles))
	}

	role := inv.ClusterRoles[0]
	if role.Name != "wildcard-reader" || len(role.Rules) != 1 {
		t.Fatalf("unexpected ClusterRole: %+v", role)
	}
	if !role.MetadataCollected || role.Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" {
		t.Fatalf("ClusterRole metadata was not preserved: %+v", role)
	}

	rule := role.Rules[0]
	if len(rule.Verbs) != 1 || rule.Verbs[0] != "*" {
		t.Errorf("unexpected verbs: %+v", rule.Verbs)
	}
	if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "*" {
		t.Errorf("unexpected API groups: %+v", rule.APIGroups)
	}
	if len(rule.Resources) != 1 || rule.Resources[0] != "*" {
		t.Errorf("unexpected resources: %+v", rule.Resources)
	}
	if len(rule.NonResourceURLs) != 2 ||
		rule.NonResourceURLs[0] != "/metrics" ||
		rule.NonResourceURLs[1] != "/healthz" {
		t.Errorf("unexpected non-resource URLs: %+v", rule.NonResourceURLs)
	}
}

func TestCollectRoleBindings(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "app-reader-binding",
				Namespace:   "production",
				Labels:      map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"},
				Annotations: map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true"},
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "Role",
				Name:     "app-reader",
			},
			Subjects: []rbacv1.Subject{
				{
					Kind:     rbacv1.UserKind,
					APIGroup: rbacv1.GroupName,
					Name:     "alice",
				},
				{
					Kind:      rbacv1.ServiceAccountKind,
					Name:      "app-sa",
					Namespace: "production",
				},
			},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cluster-role-binding",
				Namespace: "production",
			},
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     "view",
			},
		},
	)

	inv := &Inventory{}
	if err := CollectRoleBindings(&Client{Clientset: clientset}, inv); err != nil {
		t.Fatalf("CollectRoleBindings returned an error: %v", err)
	}

	if len(inv.RoleBindings) != 2 {
		t.Fatalf("expected 2 RoleBindings, got %d", len(inv.RoleBindings))
	}

	binding := inv.RoleBindings[0]
	if binding.Name != "app-reader-binding" || binding.Namespace != "production" {
		t.Fatalf("unexpected RoleBinding identity: %+v", binding)
	}
	if !binding.MetadataCollected || binding.Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" || binding.Annotations["rbac.authorization.kubernetes.io/autoupdate"] != "true" {
		t.Fatalf("RoleBinding metadata was not preserved: %+v", binding)
	}
	if binding.RoleRef.Kind != "Role" || binding.RoleRef.Name != "app-reader" {
		t.Errorf("unexpected RoleRef: %+v", binding.RoleRef)
	}
	if len(binding.Subjects) != 2 {
		t.Fatalf("expected 2 subjects, got %d", len(binding.Subjects))
	}
	if binding.Subjects[0].Kind != rbacv1.UserKind || binding.Subjects[0].Name != "alice" {
		t.Errorf("unexpected User subject: %+v", binding.Subjects[0])
	}
	if binding.Subjects[1].Kind != rbacv1.ServiceAccountKind ||
		binding.Subjects[1].Name != "app-sa" ||
		binding.Subjects[1].Namespace != "production" {
		t.Errorf("unexpected ServiceAccount subject: %+v", binding.Subjects[1])
	}

	clusterBinding := inv.RoleBindings[1]
	if clusterBinding.RoleRef.Kind != "ClusterRole" || clusterBinding.RoleRef.Name != "view" {
		t.Errorf("expected RoleBinding to preserve ClusterRole reference, got %+v", clusterBinding.RoleRef)
	}
}

func TestCollectClusterRoleBindings(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster-admin-binding", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}, Annotations: map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true"}},
			RoleRef: rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     "cluster-admin",
			},
			Subjects: []rbacv1.Subject{
				{
					Kind:     rbacv1.GroupKind,
					APIGroup: rbacv1.GroupName,
					Name:     "system:masters",
				},
			},
		},
	)

	inv := &Inventory{}
	if err := CollectClusterRoleBindings(&Client{Clientset: clientset}, inv); err != nil {
		t.Fatalf("CollectClusterRoleBindings returned an error: %v", err)
	}

	if len(inv.ClusterRoleBindings) != 1 {
		t.Fatalf("expected 1 ClusterRoleBinding, got %d", len(inv.ClusterRoleBindings))
	}

	binding := inv.ClusterRoleBindings[0]
	if binding.Name != "cluster-admin-binding" {
		t.Errorf("unexpected binding name: %s", binding.Name)
	}
	if !binding.MetadataCollected || binding.Labels["kubernetes.io/bootstrapping"] != "rbac-defaults" || binding.Annotations["rbac.authorization.kubernetes.io/autoupdate"] != "true" {
		t.Fatalf("ClusterRoleBinding metadata was not preserved: %+v", binding)
	}
	if binding.RoleRef.Kind != "ClusterRole" || binding.RoleRef.Name != "cluster-admin" {
		t.Errorf("unexpected RoleRef: %+v", binding.RoleRef)
	}
	if len(binding.Subjects) != 1 ||
		binding.Subjects[0].Kind != rbacv1.GroupKind ||
		binding.Subjects[0].Name != "system:masters" {
		t.Errorf("unexpected subjects: %+v", binding.Subjects)
	}
}

func TestRBACCollectorsRejectInvalidInputs(t *testing.T) {
	collectors := []struct {
		name string
		fn   func(*Client, *Inventory) error
	}{
		{"Roles", CollectRoles},
		{"ClusterRoles", CollectClusterRoles},
		{"RoleBindings", CollectRoleBindings},
		{"ClusterRoleBindings", CollectClusterRoleBindings},
	}

	for _, collector := range collectors {
		t.Run(collector.name+"_nil_client", func(t *testing.T) {
			if err := collector.fn(nil, &Inventory{}); err == nil {
				t.Fatal("expected error for nil client")
			}
		})

		t.Run(collector.name+"_nil_clientset", func(t *testing.T) {
			if err := collector.fn(&Client{}, &Inventory{}); err == nil {
				t.Fatal("expected error for nil clientset")
			}
		})

		t.Run(collector.name+"_nil_inventory", func(t *testing.T) {
			if err := collector.fn(&Client{Clientset: fake.NewSimpleClientset()}, nil); err == nil {
				t.Fatal("expected error for nil inventory")
			}
		})
	}
}
