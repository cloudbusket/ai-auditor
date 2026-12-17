package checks

import "testing"

func TestKubernetesRBACObjectClassification(t *testing.T) {
	tests := []struct {
		name               string
		labels             map[string]string
		annotations        map[string]string
		metadataCollected  bool
		wantClassification string
		wantBootstrap      bool
		wantAutoupdate     bool
	}{
		{
			name:               "bootstrap managed and autoupdate enabled",
			labels:             map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
			annotations:        map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
			metadataCollected:  true,
			wantClassification: "bootstrap_managed",
			wantBootstrap:      true,
			wantAutoupdate:     true,
		},
		{
			name:               "bootstrap managed without autoupdate",
			labels:             map[string]string{kubernetesRBACBootstrapLabel: kubernetesRBACBootstrapValue},
			annotations:        map[string]string{kubernetesRBACAutoupdateAnnotation: "false"},
			metadataCollected:  true,
			wantClassification: "bootstrap_managed",
			wantBootstrap:      true,
		},
		{
			name:               "metadata collected without bootstrap marker",
			labels:             map[string]string{"app": "example"},
			annotations:        map[string]string{kubernetesRBACAutoupdateAnnotation: "true"},
			metadataCollected:  true,
			wantClassification: "not_bootstrap_marked",
			wantAutoupdate:     true,
		},
		{
			name:               "metadata unavailable",
			metadataCollected:  false,
			wantClassification: "metadata_unavailable",
		},
		{
			name:               "bootstrap label with unexpected value",
			labels:             map[string]string{kubernetesRBACBootstrapLabel: "something-else"},
			metadataCollected:  true,
			wantClassification: "not_bootstrap_marked",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kubernetesRBACObjectClassification(
				tt.labels, tt.annotations, tt.metadataCollected,
			)

			if got["classification"] != tt.wantClassification {
				t.Errorf("classification = %#v, want %q", got["classification"], tt.wantClassification)
			}
			if got["metadata_status"] != map[bool]string{true: "collected", false: "metadata_unavailable"}[tt.metadataCollected] {
				t.Errorf("metadata_status = %#v", got["metadata_status"])
			}
			if got["bootstrap_managed"] != tt.wantBootstrap {
				t.Errorf("bootstrap_managed = %#v, want %v", got["bootstrap_managed"], tt.wantBootstrap)
			}
			if got["autoupdate_enabled"] != tt.wantAutoupdate {
				t.Errorf("autoupdate_enabled = %#v, want %v", got["autoupdate_enabled"], tt.wantAutoupdate)
			}
		})
	}
}
