package serviceassessment

import (
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"
)

func TestAssessServiceClassification(t *testing.T) {
	tests := []struct {
		name           string
		service        inventory.ServiceInfo
		classification Classification
		visible        bool
		review         bool
	}{
		{
			name: "Apache application",
			service: inventory.ServiceInfo{
				Name:  "apache2.service",
				State: "active",
			},
			classification: ClassificationApplication,
			visible:        true,
		},
		{
			name: "Docker infrastructure",
			service: inventory.ServiceInfo{
				Name:  "docker.service",
				State: "active",
			},
			classification: ClassificationInfrastructure,
			visible:        true,
		},
		{
			name: "Prometheus monitoring",
			service: inventory.ServiceInfo{
				Name:  "prometheus.service",
				State: "active",
			},
			classification: ClassificationMonitoring,
			visible:        true,
		},
		{
			name: "systemd OS service",
			service: inventory.ServiceInfo{
				Name:         "systemd-journald.service",
				State:        "active",
				FragmentPath: "/usr/lib/systemd/system/systemd-journald.service",
			},
			classification: ClassificationOperatingSystem,
			visible:        false,
		},
		{
			name: "Ubuntu OS service",
			service: inventory.ServiceInfo{
				Name:         "apt-daily.service",
				State:        "inactive",
				FragmentPath: "/usr/lib/systemd/system/apt-daily.service",
			},
			classification: ClassificationOperatingSystem,
			visible:        false,
		},
		{
			name: "unknown vendor service",
			service: inventory.ServiceInfo{
				Name:         "custom-worker.service",
				State:        "active",
				FragmentPath: "/usr/lib/systemd/system/custom-worker.service",
			},
			classification: ClassificationUnknown,
			visible:        false,
		},
		{
			name: "unknown local service",
			service: inventory.ServiceInfo{
				Name:         "my-application.service",
				State:        "active",
				FragmentPath: "/etc/systemd/system/my-application.service",
			},
			classification: ClassificationUnknown,
			visible:        true,
			review:         true,
		},
		{
			name: "unknown service without fragment path",
			service: inventory.ServiceInfo{
				Name:  "unrecognized.service",
				State: "active",
			},
			classification: ClassificationUnknown,
			visible:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := assessService(tt.service)

			if got.Classification != tt.classification {
				t.Errorf("classification = %q, want %q",
					got.Classification, tt.classification)
			}

			if got.Visible != tt.visible {
				t.Errorf("visible = %v, want %v", got.Visible, tt.visible)
			}

			if got.ReviewRequired != tt.review {
				t.Errorf("review_required = %v, want %v",
					got.ReviewRequired, tt.review)
			}
		})
	}
}

func TestAssessServiceHealth(t *testing.T) {
	tests := []struct {
		name    string
		service inventory.ServiceInfo
		health  Health
	}{
		{
			name: "active service",
			service: inventory.ServiceInfo{
				Name:     "apache2.service",
				State:    "active",
				SubState: "running",
			},
			health: HealthHealthy,
		},
		{
			name: "failed service",
			service: inventory.ServiceInfo{
				Name:     "apache2.service",
				State:    "failed",
				SubState: "failed",
			},
			health: HealthCritical,
		},
		{
			name: "failed OS service",
			service: inventory.ServiceInfo{
				Name:         "systemd-journald.service",
				State:        "failed",
				SubState:     "failed",
				FragmentPath: "/usr/lib/systemd/system/systemd-journald.service",
			},
			health: HealthCritical,
		},
		{
			name: "automatic restart loop",
			service: inventory.ServiceInfo{
				Name:     "custom-worker.service",
				State:    "activating",
				SubState: "auto-restart",
			},
			health: HealthWarning,
		},
		{
			name: "successful inactive oneshot",
			service: inventory.ServiceInfo{
				Name:   "apt-daily.service",
				State:  "inactive",
				Type:   "oneshot",
				Result: "success",
			},
			health: HealthNotApplicable,
		},
		{
			name: "inactive socket activated service",
			service: inventory.ServiceInfo{
				Name:  "custom-worker.service",
				State: "inactive",
				Type:  "simple",
			},
			health: HealthNotApplicable,
		},
		{
			name: "unknown state",
			service: inventory.ServiceInfo{
				Name:  "custom-worker.service",
				State: "unknown",
			},
			health: HealthNotApplicable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := determineHealth(tt.service)

			if got != tt.health {
				t.Errorf("health = %q, want %q", got, tt.health)
			}
		})
	}
}

func TestCriticalOSServiceRemainsVisible(t *testing.T) {
	service := inventory.ServiceInfo{
		Name:         "systemd-journald.service",
		State:        "failed",
		SubState:     "failed",
		FragmentPath: "/usr/lib/systemd/system/systemd-journald.service",
	}

	got := assessService(service)

	if got.Classification != ClassificationOperatingSystem {
		t.Fatalf("classification = %q, want operating_system",
			got.Classification)
	}

	if got.Health != HealthCritical {
		t.Fatalf("health = %q, want critical", got.Health)
	}

	if !got.Visible {
		t.Fatal("failed OS service must remain visible")
	}
}

func TestAssessServicesPreservesAllServices(t *testing.T) {
	services := []inventory.ServiceInfo{
		{Name: "apache2.service", State: "active"},
		{Name: "systemd-journald.service", State: "active"},
		{Name: "custom-worker.service", State: "active"},
	}

	got := AssessServices(services)

	if len(got) != len(services) {
		t.Fatalf("got %d assessments, want %d", len(got), len(services))
	}
}
