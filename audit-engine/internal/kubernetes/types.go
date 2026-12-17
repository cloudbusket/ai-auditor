package kubernetes

import "time"

type CollectionResult struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

const (
	CollectionSuccess      = "success"
	CollectionFailed       = "failed"
	CollectionNotAttempted = "not_attempted"
)

// ExpectedCollectionResources returns the Kubernetes resources whose
// collection status is tracked by the inventory and audit report.
func ExpectedCollectionResources() []string {
	return []string{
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
}

type Inventory struct {
	Configured      bool      `json:"configured"`
	Connected       bool      `json:"connected"`
	Context         string    `json:"context,omitempty"`
	ServerVersion   string    `json:"server_version,omitempty"`
	PlatformVersion string    `json:"platform_version,omitempty"`
	Error           string    `json:"error,omitempty"`
	CollectedAt     time.Time `json:"collected_at,omitempty"`

	Nodes               []Node               `json:"nodes,omitempty"`
	Namespaces          []Namespace          `json:"namespaces,omitempty"`
	ServiceAccounts     []ServiceAccount     `json:"service_accounts,omitempty"`
	Pods                []Pod                `json:"pods,omitempty"`
	Deployments         []Deployment         `json:"deployments,omitempty"`
	Services            []Service            `json:"services,omitempty"`
	PersistentVolumes   []PersistentVolume   `json:"persistent_volumes,omitempty"`
	StorageClasses      []StorageClass       `json:"storage_classes,omitempty"`
	Roles               []Role               `json:"roles,omitempty"`
	ClusterRoles        []ClusterRole        `json:"cluster_roles,omitempty"`
	RoleBindings        []RoleBinding        `json:"role_bindings,omitempty"`
	ClusterRoleBindings []ClusterRoleBinding `json:"cluster_role_bindings,omitempty"`

	CollectionStatus map[string]CollectionResult `json:"collection_status,omitempty"`
	CollectionErrors []string                    `json:"collection_errors,omitempty"`
}

type Node struct {
	Name            string        `json:"name"`
	Status          string        `json:"status"`
	KubeletVersion  string        `json:"kubelet_version,omitempty"`
	OperatingSystem string        `json:"operating_system,omitempty"`
	Architecture    string        `json:"architecture,omitempty"`
	Ready           bool          `json:"ready"`
	Unschedulable   bool          `json:"unschedulable"`
	Capacity        NodeResources `json:"capacity"`
	Allocatable     NodeResources `json:"allocatable"`
}

// NodeResources represents CPU and memory quantities reported by the
// Kubernetes Node API. CPU is measured in millicores and memory in bytes.
type NodeResources struct {
	CPUMilli    int64 `json:"cpu_milli"`
	CPUSet      bool  `json:"cpu_set"`
	MemoryBytes int64 `json:"memory_bytes"`
	MemorySet   bool  `json:"memory_set"`
}

// ResourceValues stores configured container requests and limits.
// CPU is measured in millicores and memory in bytes. The Set fields
// distinguish an absent quantity from an explicitly configured zero.
type ResourceValues struct {
	CPURequestMilli    int64 `json:"cpu_request_milli"`
	CPURequestSet      bool  `json:"cpu_request_set"`
	CPULimitMilli      int64 `json:"cpu_limit_milli"`
	CPULimitSet        bool  `json:"cpu_limit_set"`
	MemoryRequestBytes int64 `json:"memory_request_bytes"`
	MemoryRequestSet   bool  `json:"memory_request_set"`
	MemoryLimitBytes   int64 `json:"memory_limit_bytes"`
	MemoryLimitSet     bool  `json:"memory_limit_set"`
}

// ContainerResource preserves resource configuration for each pod container.
// Init identifies an init container; its scheduling semantics differ from
// regular containers and will be handled separately by the analyzer.
type ContainerResource struct {
	Name            string                    `json:"name"`
	Init            bool                      `json:"init"`
	Resources       ResourceValues            `json:"resources"`
	Restartable     bool                      `json:"restartable"`
	SecurityContext *ContainerSecurityContext `json:"security_context,omitempty"`
	Mounts          []ContainerMount          `json:"mounts,omitempty"`
	RuntimeUser     *RuntimeUser              `json:"runtime_user,omitempty"`
}

type Namespace struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ServiceAccount records an account's identity and token-related configuration.
type ServiceAccount struct {
	Name                         string   `json:"name"`
	Namespace                    string   `json:"namespace"`
	AutomountServiceAccountToken *bool    `json:"automount_service_account_token,omitempty"`
	ImagePullSecrets             []string `json:"image_pull_secrets,omitempty"`
}

// SeccompProfile records the configured Linux seccomp profile.
type SeccompProfile struct {
	Type             string `json:"type"`
	LocalhostProfile string `json:"localhost_profile,omitempty"`
}

// PodSecurityContext records security settings configured at pod level.
// Pointer fields preserve the distinction between unset and explicitly set.
type PodSecurityContext struct {
	RunAsUser    *int64          `json:"run_as_user,omitempty"`
	RunAsGroup   *int64          `json:"run_as_group,omitempty"`
	RunAsNonRoot *bool           `json:"run_as_non_root,omitempty"`
	FSGroup      *int64          `json:"fs_group,omitempty"`
	Seccomp      *SeccompProfile `json:"seccomp,omitempty"`
}

// ContainerSecurityContext records security settings configured per container.
type ContainerSecurityContext struct {
	Privileged               *bool           `json:"privileged,omitempty"`
	AllowPrivilegeEscalation *bool           `json:"allow_privilege_escalation,omitempty"`
	RunAsUser                *int64          `json:"run_as_user,omitempty"`
	RunAsGroup               *int64          `json:"run_as_group,omitempty"`
	RunAsNonRoot             *bool           `json:"run_as_non_root,omitempty"`
	ReadOnlyRootFilesystem   *bool           `json:"read_only_root_filesystem,omitempty"`
	CapabilitiesAdd          []string        `json:"capabilities_add,omitempty"`
	CapabilitiesDrop         []string        `json:"capabilities_drop,omitempty"`
	Seccomp                  *SeccompProfile `json:"seccomp,omitempty"`
}

// HostPathVolume describes a pod volume backed by a path on the node.
type HostPathVolume struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type,omitempty"`
}

// ContainerMount records a container's mount of a pod volume.
type ContainerMount struct {
	VolumeName string `json:"volume_name"`
	MountPath  string `json:"mount_path"`
	ReadOnly   bool   `json:"read_only"`
}

// RuntimeUser records user identity reported by the container runtime.
type RuntimeUser struct {
	UID                int64   `json:"uid"`
	GID                int64   `json:"gid"`
	SupplementalGroups []int64 `json:"supplemental_groups,omitempty"`
}

// Pod retains observed pod configuration separately from runtime utilization.
type Pod struct {
	Name                         string              `json:"name"`
	Namespace                    string              `json:"namespace"`
	Phase                        string              `json:"phase"`
	NodeName                     string              `json:"node_name,omitempty"`
	ReadyContainers              int32               `json:"ready_containers"`
	TotalContainers              int32               `json:"total_containers"`
	RestartCount                 int32               `json:"restart_count"`
	Overhead                     ResourceValues      `json:"overhead"`
	Containers                   []ContainerResource `json:"containers,omitempty"`
	HostNetwork                  bool                `json:"host_network"`
	HostPID                      bool                `json:"host_pid"`
	HostIPC                      bool                `json:"host_ipc"`
	ShareProcessNamespace        *bool               `json:"share_process_namespace,omitempty"`
	ServiceAccountName           string              `json:"service_account_name,omitempty"`
	AutomountServiceAccountToken *bool               `json:"automount_service_account_token,omitempty"`
	SecurityContext              *PodSecurityContext `json:"security_context,omitempty"`
	HostPathVolumes              []HostPathVolume    `json:"host_path_volumes,omitempty"`
}

type Deployment struct {
	Name              string `json:"name"`
	Namespace         string `json:"namespace"`
	Replicas          int32  `json:"replicas"`
	ReadyReplicas     int32  `json:"ready_replicas"`
	AvailableReplicas int32  `json:"available_replicas"`
}

type Service struct {
	Name        string        `json:"name"`
	Namespace   string        `json:"namespace"`
	Type        string        `json:"type"`
	ClusterIP   string        `json:"cluster_ip,omitempty"`
	ExternalIPs []string      `json:"external_ips,omitempty"`
	Ports       []ServicePort `json:"ports,omitempty"`
}

type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`
	Port       int32  `json:"port"`
	TargetPort string `json:"target_port,omitempty"`
	NodePort   int32  `json:"node_port,omitempty"`
}

type PersistentVolume struct {
	Name          string   `json:"name"`
	Capacity      string   `json:"capacity,omitempty"`
	AccessModes   []string `json:"access_modes,omitempty"`
	ReclaimPolicy string   `json:"reclaim_policy,omitempty"`
	Phase         string   `json:"phase"`
	StorageClass  string   `json:"storage_class,omitempty"`
}

type StorageClass struct {
	Name              string `json:"name"`
	Provisioner       string `json:"provisioner"`
	ReclaimPolicy     string `json:"reclaim_policy,omitempty"`
	VolumeBindingMode string `json:"volume_binding_mode,omitempty"`
}

// RBACPolicyRule preserves the permissions declared by a Role or ClusterRole.
type RBACPolicyRule struct {
	Verbs           []string `json:"verbs,omitempty"`
	APIGroups       []string `json:"api_groups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resource_names,omitempty"`
	NonResourceURLs []string `json:"non_resource_urls,omitempty"`
}

// Role represents a namespaced Kubernetes RBAC Role.
type Role struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	Rules             []RBACPolicyRule  `json:"rules,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	MetadataCollected bool              `json:"metadata_collected,omitempty"`
}

// ClusterRole represents a cluster-scoped Kubernetes RBAC ClusterRole.
type ClusterRole struct {
	Name              string            `json:"name"`
	Rules             []RBACPolicyRule  `json:"rules,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	MetadataCollected bool              `json:"metadata_collected,omitempty"`
}

// RBACSubject identifies a user, group, or ServiceAccount granted permissions.
type RBACSubject struct {
	Kind      string `json:"kind"`
	APIGroup  string `json:"api_group,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// RBACRoleRef identifies the Role or ClusterRole referenced by a binding.
type RBACRoleRef struct {
	APIGroup string `json:"api_group"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// RoleBinding represents a namespaced binding to a Role or ClusterRole.
type RoleBinding struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	RoleRef           RBACRoleRef       `json:"role_ref"`
	Subjects          []RBACSubject     `json:"subjects,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	MetadataCollected bool              `json:"metadata_collected,omitempty"`
}

// ClusterRoleBinding represents a cluster-wide binding to a ClusterRole.
type ClusterRoleBinding struct {
	Name              string            `json:"name"`
	RoleRef           RBACRoleRef       `json:"role_ref"`
	Subjects          []RBACSubject     `json:"subjects,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	MetadataCollected bool              `json:"metadata_collected,omitempty"`
}
