package cmd

import "testing"

func TestResolveCloudProvider(t *testing.T) {
	tests := []struct {
		name, provider, project string
		want                    cloudProviderSelection
		wantErr                 bool
	}{
		{"legacy GCP", "", "proj", cloudProviderSelection{"gcp", "proj", true}, false},
		{"cloud omitted", "", "", cloudProviderSelection{"", "", false}, false},
		{"explicit GCP", "gcp", "proj", cloudProviderSelection{"gcp", "proj", true}, false},
		{"AWS", "aws", "", cloudProviderSelection{"aws", "", true}, false},
		{"AWS uppercase whitespace", " AWS ", "", cloudProviderSelection{"aws", "", true}, false},
		{"none", "none", "", cloudProviderSelection{"", "", false}, false},
		{"GCP missing project", "gcp", "", cloudProviderSelection{}, true},
		{"AWS with project", "aws", "proj", cloudProviderSelection{}, true},
		{"none with project", "none", "proj", cloudProviderSelection{}, true},
		{"invalid provider", "azure", "", cloudProviderSelection{}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveCloudProvider(tt.provider, tt.project)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v; wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got != tt.want {
				t.Errorf("got %#v; want %#v", got, tt.want)
			}
		})
	}
}
