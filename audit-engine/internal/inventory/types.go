package inventory

import (
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/docker"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

type Inventory struct {
	Hostname                string                  `json:"hostname"`
	Cloud                   CloudInfo               `json:"cloud,omitempty"`
	OS                      OSInfo                  `json:"os"`
	Kernel                  KernelInfo              `json:"kernel"`
	CPU                     CPUInfo                 `json:"cpu"`
	Memory                  MemoryInfo              `json:"memory"`
	Disk                    []DiskInfo              `json:"disk,omitempty"`
	DiskCollectionErrors    []string                `json:"disk_collection_errors,omitempty"`
	Network                 []NetworkInfo           `json:"network,omitempty"`
	NetworkCollectionErrors []string                `json:"network_collection_errors,omitempty"`
	Ports                   []ListeningPort         `json:"ports,omitempty"`
	PortCollectionError     string                  `json:"port_collection_error,omitempty"`
	Virtualization          Virtualization          `json:"virtualization,omitempty"`
	Services                []ServiceInfo           `json:"services,omitempty"`
	ServicesCollectionError string                  `json:"services_collection_error,omitempty"`
	Docker                  *docker.Inventory       `json:"docker,omitempty"`
	Kubernetes              *k8sinventory.Inventory `json:"kubernetes,omitempty"`
}

type OSInfo struct {
	Platform string `json:"platform"`
	Version  string `json:"version"`
	Family   string `json:"family"`
}

type KernelInfo struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`
}

type CPUInfo struct {
	Model   string `json:"model"`
	Vendor  string `json:"vendor"`
	Cores   int    `json:"cores"`
	Threads int    `json:"threads"`
}

type MemoryInfo struct {
	TotalGB uint64 `json:"total_gb"`
}

type DiskInfo struct {
	Device      string `json:"device"`
	Mount       string `json:"mount"`
	FSType      string `json:"fstype"`
	SizeGB      uint64 `json:"size_gb"`
	UsedGB      uint64 `json:"used_gb"`
	FreeGB      uint64 `json:"free_gb"`
	UsedPercent uint64 `json:"used_percent"`
}

type NetworkInfo struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac"`
	MTU   int      `json:"mtu"`
	State string   `json:"state"`
	IPv4  []string `json:"ipv4,omitempty"`
	IPv6  []string `json:"ipv6,omitempty"`
}

type ListeningPort struct {
	Protocol    string `json:"protocol"`
	Address     string `json:"address"`
	Port        uint32 `json:"port"`
	ProcessName string `json:"process_name,omitempty"`
	PID         int32  `json:"pid,omitempty"`
	Service     string `json:"service,omitempty"`
	BindScope   string `json:"bind_scope"`
}

type Virtualization struct {
	Type     string `json:"type"`
	Vendor   string `json:"vendor,omitempty"`
	Role     string `json:"role,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type CloudInfo struct {
	Provider       string            `json:"provider,omitempty"`
	ProjectID      string            `json:"project_id,omitempty"`
	ProjectNumber  string            `json:"project_number,omitempty"`
	InstanceName   string            `json:"instance_name,omitempty"`
	InstanceID     string            `json:"instance_id,omitempty"`
	Zone           string            `json:"zone,omitempty"`
	Region         string            `json:"region,omitempty"`
	MachineType    string            `json:"machine_type,omitempty"`
	InternalIP     string            `json:"internal_ip,omitempty"`
	ExternalIP     string            `json:"external_ip,omitempty"`
	ServiceAccount string            `json:"service_account,omitempty"`
	Hostname       string            `json:"hostname,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

type ServiceInfo struct {
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	State            string `json:"state"`
	SubState         string `json:"sub_state,omitempty"`
	LoadState        string `json:"load_state,omitempty"`
	UnitFileState    string `json:"unit_file_state,omitempty"`
	Enabled          bool   `json:"enabled"`
	ActiveSince      string `json:"active_since,omitempty"`
	MainPID          int    `json:"main_pid,omitempty"`
	MemoryCurrent    string `json:"memory_current,omitempty"`
	ExecStart        string `json:"exec_start,omitempty"`
	User             string `json:"user,omitempty"`
	FragmentPath     string `json:"fragment_path,omitempty"`
	Restart          string `json:"restart,omitempty"`
	NRestarts        int    `json:"n_restarts,omitempty"`
	Type             string `json:"type,omitempty"`
	Result           string `json:"result,omitempty"`
	WorkingDirectory string `json:"working_directory,omitempty"`
}
