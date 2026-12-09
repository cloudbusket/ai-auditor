package kubernetes

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func CollectPods(client *Client, inv *Inventory) error {
	if client == nil || client.Clientset == nil {
		return fmt.Errorf("Kubernetes client is not initialized")
	}
	if inv == nil {
		return fmt.Errorf("Kubernetes inventory is nil")
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	pods, err := client.Clientset.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("unable to collect Kubernetes pods: %w", err)
	}

	inv.Pods = make([]Pod, 0, len(pods.Items))

	for _, item := range pods.Items {
		pod := Pod{
			Name:                         item.Name,
			Namespace:                    item.Namespace,
			Phase:                        string(item.Status.Phase),
			NodeName:                     item.Spec.NodeName,
			TotalContainers:              int32(len(item.Spec.Containers)),
			Overhead:                     resourceListValues(item.Spec.Overhead),
			HostNetwork:                  item.Spec.HostNetwork,
			HostPID:                      item.Spec.HostPID,
			HostIPC:                      item.Spec.HostIPC,
			ShareProcessNamespace:        copyBool(item.Spec.ShareProcessNamespace),
			ServiceAccountName:           item.Spec.ServiceAccountName,
			AutomountServiceAccountToken: copyBool(item.Spec.AutomountServiceAccountToken),
			SecurityContext:              podSecurityContext(item.Spec.SecurityContext),
		}

		for _, volume := range item.Spec.Volumes {
			if volume.HostPath == nil {
				continue
			}

			hostPath := HostPathVolume{
				Name: volume.Name,
				Path: volume.HostPath.Path,
			}
			if volume.HostPath.Type != nil {
				hostPath.Type = string(*volume.HostPath.Type)
			}
			pod.HostPathVolumes = append(pod.HostPathVolumes, hostPath)
		}

		for _, container := range item.Spec.Containers {
			pod.Containers = append(pod.Containers, ContainerResource{
				Name:            container.Name,
				Resources:       containerResourceValues(container.Resources),
				SecurityContext: containerSecurityContext(container.SecurityContext),
				Mounts:          containerMounts(container.VolumeMounts),
			})
		}

		for _, container := range item.Spec.InitContainers {
			restartable := container.RestartPolicy != nil &&
				*container.RestartPolicy == corev1.ContainerRestartPolicyAlways

			pod.Containers = append(pod.Containers, ContainerResource{
				Name:            container.Name,
				Init:            true,
				Restartable:     restartable,
				Resources:       containerResourceValues(container.Resources),
				SecurityContext: containerSecurityContext(container.SecurityContext),
				Mounts:          containerMounts(container.VolumeMounts),
			})
		}

		for _, status := range item.Status.ContainerStatuses {
			if status.Ready {
				pod.ReadyContainers++
			}
			pod.RestartCount += status.RestartCount

			if status.User != nil && status.User.Linux != nil {
				for i := range pod.Containers {
					if pod.Containers[i].Name != status.Name {
						continue
					}

					linuxUser := status.User.Linux
					pod.Containers[i].RuntimeUser = &RuntimeUser{
						UID:                linuxUser.UID,
						GID:                linuxUser.GID,
						SupplementalGroups: append([]int64(nil), linuxUser.SupplementalGroups...),
					}
					break
				}
			}
		}

		inv.Pods = append(inv.Pods, pod)
	}

	inv.CollectedAt = time.Now().UTC()
	return nil
}

// copyBool preserves nil to distinguish an unset field from an explicit false.
func copyBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// copyInt64 preserves nil to distinguish an unset field from an explicit zero.
func copyInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func seccompProfile(profile *corev1.SeccompProfile) *SeccompProfile {
	if profile == nil {
		return nil
	}

	result := &SeccompProfile{
		Type: string(profile.Type),
	}
	if profile.LocalhostProfile != nil {
		result.LocalhostProfile = *profile.LocalhostProfile
	}
	return result
}

func podSecurityContext(context *corev1.PodSecurityContext) *PodSecurityContext {
	if context == nil {
		return nil
	}

	return &PodSecurityContext{
		RunAsUser:    copyInt64(context.RunAsUser),
		RunAsGroup:   copyInt64(context.RunAsGroup),
		RunAsNonRoot: copyBool(context.RunAsNonRoot),
		FSGroup:      copyInt64(context.FSGroup),
		Seccomp:      seccompProfile(context.SeccompProfile),
	}
}

func containerSecurityContext(context *corev1.SecurityContext) *ContainerSecurityContext {
	if context == nil {
		return nil
	}

	result := &ContainerSecurityContext{
		Privileged:               copyBool(context.Privileged),
		AllowPrivilegeEscalation: copyBool(context.AllowPrivilegeEscalation),
		RunAsUser:                copyInt64(context.RunAsUser),
		RunAsGroup:               copyInt64(context.RunAsGroup),
		RunAsNonRoot:             copyBool(context.RunAsNonRoot),
		ReadOnlyRootFilesystem:   copyBool(context.ReadOnlyRootFilesystem),
		Seccomp:                  seccompProfile(context.SeccompProfile),
	}

	if context.Capabilities != nil {
		for _, capability := range context.Capabilities.Add {
			result.CapabilitiesAdd = append(result.CapabilitiesAdd, string(capability))
		}
		for _, capability := range context.Capabilities.Drop {
			result.CapabilitiesDrop = append(result.CapabilitiesDrop, string(capability))
		}
	}

	return result
}

func containerMounts(mounts []corev1.VolumeMount) []ContainerMount {
	if len(mounts) == 0 {
		return nil
	}

	result := make([]ContainerMount, 0, len(mounts))
	for _, mount := range mounts {
		result = append(result, ContainerMount{
			VolumeName: mount.Name,
			MountPath:  mount.MountPath,
			ReadOnly:   mount.ReadOnly,
		})
	}
	return result
}

// resourceListValues extracts CPU and memory quantities from a Kubernetes
// resource list while preserving whether each quantity was present.
func resourceListValues(resources corev1.ResourceList) ResourceValues {
	result := ResourceValues{}

	if quantity, ok := resources[corev1.ResourceCPU]; ok {
		result.CPURequestMilli = quantity.MilliValue()
		result.CPURequestSet = true
	}
	if quantity, ok := resources[corev1.ResourceMemory]; ok {
		result.MemoryRequestBytes = quantity.Value()
		result.MemoryRequestSet = true
	}

	return result
}

// containerResourceValues extracts configured requests and limits without
// treating missing quantities as zero-valued configuration.
func containerResourceValues(requirements corev1.ResourceRequirements) ResourceValues {
	result := ResourceValues{}

	if quantity, ok := requirements.Requests[corev1.ResourceCPU]; ok {
		result.CPURequestMilli = quantity.MilliValue()
		result.CPURequestSet = true
	}
	if quantity, ok := requirements.Limits[corev1.ResourceCPU]; ok {
		result.CPULimitMilli = quantity.MilliValue()
		result.CPULimitSet = true
	}
	if quantity, ok := requirements.Requests[corev1.ResourceMemory]; ok {
		result.MemoryRequestBytes = quantity.Value()
		result.MemoryRequestSet = true
	}
	if quantity, ok := requirements.Limits[corev1.ResourceMemory]; ok {
		result.MemoryLimitBytes = quantity.Value()
		result.MemoryLimitSet = true
	}

	return result
}
