package cmd

import (
	"fmt"
	"strings"
)

type cloudProviderSelection struct {
	provider  string
	projectID string
	enabled   bool
}

func resolveCloudProvider(provider, projectID string) (cloudProviderSelection, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	projectID = strings.TrimSpace(projectID)

	// Preserve the existing behavior when --cloud-provider is omitted.
	if provider == "" {
		if projectID != "" {
			return cloudProviderSelection{
				provider:  "gcp",
				projectID: projectID,
				enabled:   true,
			}, nil
		}

		return cloudProviderSelection{enabled: false}, nil
	}

	switch provider {
	case "gcp":
		if projectID == "" {
			return cloudProviderSelection{}, fmt.Errorf(
				"--cloud-provider gcp requires --cloud-project",
			)
		}

		return cloudProviderSelection{
			provider:  "gcp",
			projectID: projectID,
			enabled:   true,
		}, nil

	case "aws":
		if projectID != "" {
			return cloudProviderSelection{}, fmt.Errorf(
				"--cloud-project cannot be used with --cloud-provider aws",
			)
		}

		return cloudProviderSelection{
			provider: "aws",
			enabled:  true,
		}, nil

	case "none":
		if projectID != "" {
			return cloudProviderSelection{}, fmt.Errorf(
				"--cloud-project cannot be used with --cloud-provider none",
			)
		}

		return cloudProviderSelection{enabled: false}, nil

	default:
		return cloudProviderSelection{}, fmt.Errorf(
			"unsupported cloud provider %q: use gcp, aws, or none",
			provider,
		)
	}
}
