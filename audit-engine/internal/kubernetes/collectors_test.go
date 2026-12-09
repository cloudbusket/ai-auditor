package kubernetes

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
)

func TestCollectNodes(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
			Status: corev1.NodeStatus{
				Capacity: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("4"),
					corev1.ResourceMemory: resource.MustParse("8Gi"),
				},
				Allocatable: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("3500m"),
					corev1.ResourceMemory: resource.MustParse("7Gi"),
				},
				NodeInfo: corev1.NodeSystemInfo{
					KubeletVersion:  "v1.30.0",
					OperatingSystem: "linux",
					Architecture:    "amd64",
				},
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				},
			},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectNodes(client, inv); err != nil {
		t.Fatalf("CollectNodes returned an error: %v", err)
	}

	if len(inv.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(inv.Nodes))
	}

	node := inv.Nodes[0]
	if node.Name != "worker-1" || !node.Ready || !node.Unschedulable {
		t.Errorf("unexpected node inventory: %+v", node)
	}
	if node.KubeletVersion != "v1.30.0" {
		t.Errorf("unexpected kubelet version: %s", node.KubeletVersion)
	}

	if node.Capacity.CPUMilli != 4000 || !node.Capacity.CPUSet {
		t.Errorf("unexpected node CPU capacity: %+v", node.Capacity)
	}
	if node.Capacity.MemoryBytes != 8*1024*1024*1024 || !node.Capacity.MemorySet {
		t.Errorf("unexpected node memory capacity: %+v", node.Capacity)
	}
	if node.Allocatable.CPUMilli != 3500 || !node.Allocatable.CPUSet {
		t.Errorf("unexpected node allocatable CPU: %+v", node.Allocatable)
	}
	if node.Allocatable.MemoryBytes != 7*1024*1024*1024 || !node.Allocatable.MemorySet {
		t.Errorf("unexpected node allocatable memory: %+v", node.Allocatable)
	}
}

func TestCollectNamespaces(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: "production"},
			Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectNamespaces(client, inv); err != nil {
		t.Fatalf("CollectNamespaces returned an error: %v", err)
	}

	if len(inv.Namespaces) != 1 {
		t.Fatalf("expected 1 namespace, got %d", len(inv.Namespaces))
	}

	ns := inv.Namespaces[0]
	if ns.Name != "production" || ns.Status != "Active" {
		t.Errorf("unexpected namespace inventory: %+v", ns)
	}
}

func TestCollectPods(t *testing.T) {
	restartAlways := corev1.ContainerRestartPolicyAlways
	clientset := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "web-1",
				Namespace: "production",
			},
			Spec: corev1.PodSpec{
				NodeName: "worker-1",
				Overhead: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("32Mi"),
				},
				Containers: []corev1.Container{
					{
						Name: "web",
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("250m"),
								corev1.ResourceMemory: resource.MustParse("128Mi"),
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("500m"),
								corev1.ResourceMemory: resource.MustParse("256Mi"),
							},
						},
					},
					{Name: "sidecar"},
				},
				InitContainers: []corev1.Container{
					{
						Name:          "init-setup",
						RestartPolicy: &restartAlways,
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("100m"),
								corev1.ResourceMemory: resource.MustParse("64Mi"),
							},
						},
					},
					{Name: "init-ordinary"},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Ready: true, RestartCount: 2},
					{Ready: false, RestartCount: 1},
				},
			},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectPods(client, inv); err != nil {
		t.Fatalf("CollectPods returned an error: %v", err)
	}

	if len(inv.Pods) != 1 {
		t.Fatalf("expected 1 pod, got %d", len(inv.Pods))
	}

	pod := inv.Pods[0]
	if pod.Name != "web-1" || pod.Namespace != "production" {
		t.Errorf("unexpected pod identity: %+v", pod)
	}
	if pod.Phase != "Running" || pod.NodeName != "worker-1" {
		t.Errorf("unexpected pod placement/status: %+v", pod)
	}
	if pod.ReadyContainers != 1 || pod.TotalContainers != 2 {
		t.Errorf("unexpected container readiness: %+v", pod)
	}
	if pod.RestartCount != 3 {
		t.Errorf("expected 3 restarts, got %d", pod.RestartCount)
	}

	if pod.Overhead.CPURequestMilli != 100 || !pod.Overhead.CPURequestSet {
		t.Errorf("unexpected pod CPU overhead: %+v", pod.Overhead)
	}
	if pod.Overhead.MemoryRequestBytes != 32*1024*1024 || !pod.Overhead.MemoryRequestSet {
		t.Errorf("unexpected pod memory overhead: %+v", pod.Overhead)
	}

	if len(pod.Containers) != 4 {
		t.Fatalf("expected 4 container resource entries, got %d", len(pod.Containers))
	}

	web := pod.Containers[0]
	if web.Name != "web" || web.Init {
		t.Errorf("unexpected web container entry: %+v", web)
	}
	if web.Resources.CPURequestMilli != 250 || !web.Resources.CPURequestSet {
		t.Errorf("unexpected web CPU request: %+v", web.Resources)
	}
	if web.Resources.CPULimitMilli != 500 || !web.Resources.CPULimitSet {
		t.Errorf("unexpected web CPU limit: %+v", web.Resources)
	}
	if web.Resources.MemoryRequestBytes != 128*1024*1024 || !web.Resources.MemoryRequestSet {
		t.Errorf("unexpected web memory request: %+v", web.Resources)
	}
	if web.Resources.MemoryLimitBytes != 256*1024*1024 || !web.Resources.MemoryLimitSet {
		t.Errorf("unexpected web memory limit: %+v", web.Resources)
	}

	sidecar := pod.Containers[1]
	if sidecar.Name != "sidecar" || sidecar.Init {
		t.Errorf("unexpected sidecar entry: %+v", sidecar)
	}
	if sidecar.Resources.CPURequestSet || sidecar.Resources.CPULimitSet ||
		sidecar.Resources.MemoryRequestSet || sidecar.Resources.MemoryLimitSet {
		t.Errorf("expected sidecar resource values to be unset: %+v", sidecar.Resources)
	}

	initContainer := pod.Containers[2]
	if initContainer.Name != "init-setup" || !initContainer.Init || !initContainer.Restartable {
		t.Errorf("unexpected init-container entry: %+v", initContainer)
	}
	if initContainer.Resources.CPURequestMilli != 100 || !initContainer.Resources.CPURequestSet {
		t.Errorf("unexpected init CPU request: %+v", initContainer.Resources)
	}
	if initContainer.Resources.MemoryRequestBytes != 64*1024*1024 || !initContainer.Resources.MemoryRequestSet {
		t.Errorf("unexpected init memory request: %+v", initContainer.Resources)
	}
	if initContainer.Resources.CPULimitSet || initContainer.Resources.MemoryLimitSet {
		t.Errorf("expected init-container limits to be unset: %+v", initContainer.Resources)
	}
	ordinaryInit := pod.Containers[3]
	if ordinaryInit.Name != "init-ordinary" || !ordinaryInit.Init || ordinaryInit.Restartable {
		t.Errorf("unexpected ordinary init-container entry: %+v", ordinaryInit)
	}
}

func TestCollectPodsSecurityConfiguration(t *testing.T) {
	runAsUser := int64(10001)
	runAsGroup := int64(10002)
	runAsNonRoot := true
	privileged := true
	allowPrivilegeEscalation := false
	readOnlyRootFilesystem := true
	automountToken := false
	shareProcessNamespace := false
	hostPathType := corev1.HostPathDirectoryOrCreate
	seccompType := corev1.SeccompProfileTypeRuntimeDefault
	restartAlways := corev1.ContainerRestartPolicyAlways

	clientset := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "secure-workload",
				Namespace: "production",
			},
			Spec: corev1.PodSpec{
				HostNetwork:                  true,
				HostPID:                      true,
				HostIPC:                      false,
				ShareProcessNamespace:        &shareProcessNamespace,
				ServiceAccountName:           "workload-sa",
				AutomountServiceAccountToken: &automountToken,
				SecurityContext: &corev1.PodSecurityContext{
					RunAsUser:    &runAsUser,
					RunAsGroup:   &runAsGroup,
					RunAsNonRoot: &runAsNonRoot,
					SeccompProfile: &corev1.SeccompProfile{
						Type: seccompType,
					},
				},
				Volumes: []corev1.Volume{
					{
						Name: "host-data",
						VolumeSource: corev1.VolumeSource{
							HostPath: &corev1.HostPathVolumeSource{
								Path: "/var/lib/workload",
								Type: &hostPathType,
							},
						},
					},
				},
				Containers: []corev1.Container{
					{
						Name: "app",
						SecurityContext: &corev1.SecurityContext{
							Privileged:               &privileged,
							AllowPrivilegeEscalation: &allowPrivilegeEscalation,
							RunAsUser:                &runAsUser,
							RunAsNonRoot:             &runAsNonRoot,
							ReadOnlyRootFilesystem:   &readOnlyRootFilesystem,
							Capabilities: &corev1.Capabilities{
								Add:  []corev1.Capability{"SYS_ADMIN"},
								Drop: []corev1.Capability{"ALL"},
							},
						},
						VolumeMounts: []corev1.VolumeMount{
							{
								Name:      "host-data",
								MountPath: "/data",
								ReadOnly:  true,
							},
						},
					},
					{
						Name: "unset-security",
					},
				},
				InitContainers: []corev1.Container{
					{
						Name:          "init-setup",
						RestartPolicy: &restartAlways,
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &allowPrivilegeEscalation,
						},
					},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{
						Name:  "app",
						Ready: true,
						User: &corev1.ContainerUser{
							Linux: &corev1.LinuxContainerUser{
								UID:                10001,
								GID:                10002,
								SupplementalGroups: []int64{10003, 10004},
							},
						},
					},
				},
			},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectPods(client, inv); err != nil {
		t.Fatalf("CollectPods returned an error: %v", err)
	}
	if len(inv.Pods) != 1 {
		t.Fatalf("expected 1 pod, got %d", len(inv.Pods))
	}

	pod := inv.Pods[0]

	if !pod.HostNetwork || !pod.HostPID || pod.HostIPC {
		t.Errorf("unexpected host namespace settings: network=%v pid=%v ipc=%v",
			pod.HostNetwork, pod.HostPID, pod.HostIPC)
	}
	if pod.ShareProcessNamespace == nil || *pod.ShareProcessNamespace {
		t.Errorf("expected explicitly false ShareProcessNamespace, got %v", pod.ShareProcessNamespace)
	}
	if pod.ServiceAccountName != "workload-sa" {
		t.Errorf("unexpected service account: %q", pod.ServiceAccountName)
	}
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Errorf("expected explicitly false service-account token automount, got %v",
			pod.AutomountServiceAccountToken)
	}

	if pod.SecurityContext == nil {
		t.Fatal("expected pod security context")
	}
	if pod.SecurityContext.RunAsUser == nil || *pod.SecurityContext.RunAsUser != runAsUser {
		t.Errorf("unexpected pod runAsUser: %v", pod.SecurityContext.RunAsUser)
	}
	if pod.SecurityContext.RunAsGroup == nil || *pod.SecurityContext.RunAsGroup != runAsGroup {
		t.Errorf("unexpected pod runAsGroup: %v", pod.SecurityContext.RunAsGroup)
	}
	if pod.SecurityContext.RunAsNonRoot == nil || !*pod.SecurityContext.RunAsNonRoot {
		t.Errorf("expected pod runAsNonRoot=true, got %v", pod.SecurityContext.RunAsNonRoot)
	}
	if pod.SecurityContext.Seccomp == nil ||
		pod.SecurityContext.Seccomp.Type != string(corev1.SeccompProfileTypeRuntimeDefault) {
		t.Errorf("unexpected pod seccomp profile: %+v", pod.SecurityContext.Seccomp)
	}

	if len(pod.HostPathVolumes) != 1 {
		t.Fatalf("expected 1 hostPath volume, got %d", len(pod.HostPathVolumes))
	}
	hostPath := pod.HostPathVolumes[0]
	if hostPath.Name != "host-data" ||
		hostPath.Path != "/var/lib/workload" ||
		hostPath.Type != string(corev1.HostPathDirectoryOrCreate) {
		t.Errorf("unexpected hostPath volume: %+v", hostPath)
	}

	if len(pod.Containers) != 3 {
		t.Fatalf("expected 3 container entries, got %d", len(pod.Containers))
	}

	app := pod.Containers[0]
	if app.Name != "app" || app.Init {
		t.Fatalf("unexpected app container: %+v", app)
	}
	if app.SecurityContext == nil {
		t.Fatal("expected app container security context")
	}
	if app.SecurityContext.Privileged == nil || !*app.SecurityContext.Privileged {
		t.Errorf("expected privileged=true, got %v", app.SecurityContext.Privileged)
	}
	if app.SecurityContext.AllowPrivilegeEscalation == nil ||
		*app.SecurityContext.AllowPrivilegeEscalation {
		t.Errorf("expected allowPrivilegeEscalation=false, got %v",
			app.SecurityContext.AllowPrivilegeEscalation)
	}
	if app.SecurityContext.RunAsUser == nil || *app.SecurityContext.RunAsUser != runAsUser {
		t.Errorf("unexpected app runAsUser: %v", app.SecurityContext.RunAsUser)
	}
	if app.SecurityContext.RunAsNonRoot == nil || !*app.SecurityContext.RunAsNonRoot {
		t.Errorf("expected app runAsNonRoot=true, got %v", app.SecurityContext.RunAsNonRoot)
	}
	if app.SecurityContext.ReadOnlyRootFilesystem == nil ||
		!*app.SecurityContext.ReadOnlyRootFilesystem {
		t.Errorf("expected readOnlyRootFilesystem=true, got %v",
			app.SecurityContext.ReadOnlyRootFilesystem)
	}
	if len(app.SecurityContext.CapabilitiesAdd) != 1 ||
		app.SecurityContext.CapabilitiesAdd[0] != "SYS_ADMIN" {
		t.Errorf("unexpected added capabilities: %v", app.SecurityContext.CapabilitiesAdd)
	}
	if len(app.SecurityContext.CapabilitiesDrop) != 1 ||
		app.SecurityContext.CapabilitiesDrop[0] != "ALL" {
		t.Errorf("unexpected dropped capabilities: %v", app.SecurityContext.CapabilitiesDrop)
	}

	if len(app.Mounts) != 1 {
		t.Fatalf("expected 1 app mount, got %d", len(app.Mounts))
	}
	if app.Mounts[0].VolumeName != "host-data" ||
		app.Mounts[0].MountPath != "/data" ||
		!app.Mounts[0].ReadOnly {
		t.Errorf("unexpected app mount: %+v", app.Mounts[0])
	}

	if app.RuntimeUser == nil {
		t.Fatal("expected runtime user for app container")
	}
	if app.RuntimeUser.UID != 10001 || app.RuntimeUser.GID != 10002 {
		t.Errorf("unexpected runtime UID/GID: %+v", app.RuntimeUser)
	}
	if len(app.RuntimeUser.SupplementalGroups) != 2 ||
		app.RuntimeUser.SupplementalGroups[0] != 10003 ||
		app.RuntimeUser.SupplementalGroups[1] != 10004 {
		t.Errorf("unexpected runtime supplemental groups: %v",
			app.RuntimeUser.SupplementalGroups)
	}

	unset := pod.Containers[1]
	if unset.Name != "unset-security" {
		t.Fatalf("unexpected second container: %+v", unset)
	}
	if unset.SecurityContext != nil {
		t.Errorf("expected absent container security context to remain nil: %+v",
			unset.SecurityContext)
	}
	if unset.RuntimeUser != nil {
		t.Errorf("expected absent runtime user to remain nil: %+v", unset.RuntimeUser)
	}

	init := pod.Containers[2]
	if init.Name != "init-setup" || !init.Init || !init.Restartable {
		t.Errorf("unexpected init container: %+v", init)
	}
	if init.SecurityContext == nil ||
		init.SecurityContext.AllowPrivilegeEscalation == nil ||
		*init.SecurityContext.AllowPrivilegeEscalation {
		t.Errorf("expected init allowPrivilegeEscalation=false: %+v", init.SecurityContext)
	}
	if init.SecurityContext.Privileged != nil {
		t.Errorf("expected unset init privileged field to remain nil: %v",
			init.SecurityContext.Privileged)
	}
}

func TestCollectDeployments(t *testing.T) {
	replicas := int32(3)

	clientset := fake.NewSimpleClientset(
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "web",
				Namespace: "production",
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
			},
			Status: appsv1.DeploymentStatus{
				ReadyReplicas:     2,
				AvailableReplicas: 2,
			},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectDeployments(client, inv); err != nil {
		t.Fatalf("CollectDeployments returned an error: %v", err)
	}

	if len(inv.Deployments) != 1 {
		t.Fatalf("expected 1 deployment, got %d", len(inv.Deployments))
	}

	deployment := inv.Deployments[0]
	if deployment.Name != "web" || deployment.Namespace != "production" {
		t.Errorf("unexpected deployment identity: %+v", deployment)
	}
	if deployment.Replicas != 3 ||
		deployment.ReadyReplicas != 2 ||
		deployment.AvailableReplicas != 2 {
		t.Errorf("unexpected deployment replica counts: %+v", deployment)
	}
}

func TestCollectServices(t *testing.T) {
	clientset := fake.NewSimpleClientset(
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "web-service",
				Namespace: "production",
			},
			Spec: corev1.ServiceSpec{
				Type:      corev1.ServiceTypeNodePort,
				ClusterIP: "10.0.0.10",
				ExternalIPs: []string{
					"203.0.113.10",
				},
				Ports: []corev1.ServicePort{
					{
						Name:       "http",
						Protocol:   corev1.ProtocolTCP,
						Port:       80,
						TargetPort: intstr.FromInt32(8080),
						NodePort:   30080,
					},
				},
			},
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectServices(client, inv); err != nil {
		t.Fatalf("CollectServices returned an error: %v", err)
	}

	if len(inv.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(inv.Services))
	}

	service := inv.Services[0]
	if service.Name != "web-service" || service.Type != "NodePort" {
		t.Errorf("unexpected service identity/type: %+v", service)
	}
	if service.ClusterIP != "10.0.0.10" || len(service.ExternalIPs) != 1 {
		t.Errorf("unexpected service addressing: %+v", service)
	}
	if len(service.Ports) != 1 {
		t.Fatalf("expected 1 service port, got %d", len(service.Ports))
	}

	port := service.Ports[0]
	if port.Port != 80 || port.TargetPort != "8080" || port.NodePort != 30080 {
		t.Errorf("unexpected service port: %+v", port)
	}
}

func TestCollectStorage(t *testing.T) {
	reclaimPolicy := corev1.PersistentVolumeReclaimRetain
	bindingMode := storagev1.VolumeBindingImmediate

	clientset := fake.NewSimpleClientset(
		&corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "data-volume"},
			Spec: corev1.PersistentVolumeSpec{
				Capacity: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("20Gi"),
				},
				AccessModes: []corev1.PersistentVolumeAccessMode{
					corev1.ReadWriteOnce,
				},
				PersistentVolumeReclaimPolicy: reclaimPolicy,
				StorageClassName:              "fast-storage",
			},
			Status: corev1.PersistentVolumeStatus{
				Phase: corev1.VolumeBound,
			},
		},
		&storagev1.StorageClass{
			ObjectMeta:        metav1.ObjectMeta{Name: "fast-storage"},
			Provisioner:       "kubernetes.io/gce-pd",
			ReclaimPolicy:     &reclaimPolicy,
			VolumeBindingMode: &bindingMode,
		},
	)

	client := &Client{Clientset: clientset}
	inv := &Inventory{}

	if err := CollectStorage(client, inv); err != nil {
		t.Fatalf("CollectStorage returned an error: %v", err)
	}

	if len(inv.PersistentVolumes) != 1 {
		t.Fatalf("expected 1 persistent volume, got %d", len(inv.PersistentVolumes))
	}

	pv := inv.PersistentVolumes[0]
	if pv.Name != "data-volume" || pv.Capacity != "20Gi" {
		t.Errorf("unexpected persistent volume: %+v", pv)
	}
	if pv.Phase != "Bound" || pv.StorageClass != "fast-storage" {
		t.Errorf("unexpected persistent volume status: %+v", pv)
	}
	if len(pv.AccessModes) != 1 || pv.AccessModes[0] != "ReadWriteOnce" {
		t.Errorf("unexpected access modes: %+v", pv.AccessModes)
	}

	if len(inv.StorageClasses) != 1 {
		t.Fatalf("expected 1 storage class, got %d", len(inv.StorageClasses))
	}

	sc := inv.StorageClasses[0]
	if sc.Name != "fast-storage" || sc.Provisioner != "kubernetes.io/gce-pd" {
		t.Errorf("unexpected storage class: %+v", sc)
	}
	if sc.ReclaimPolicy != "Retain" || sc.VolumeBindingMode != "Immediate" {
		t.Errorf("unexpected storage class policies: %+v", sc)
	}
}

func TestResourceListValuesEmpty(t *testing.T) {
	got := resourceListValues(corev1.ResourceList{})

	if got.CPURequestSet || got.MemoryRequestSet {
		t.Errorf("expected empty resource list quantities to remain unset: %+v", got)
	}
}
