package checks

import (
	inventorypkg "github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"
	k8sinventory "github.com/cloudbusket/ai-auditor/audit-engine/internal/kubernetes"
)

// RunKubernetesChecks collects infrastructure inventory and runs
// only the Kubernetes security checks.
func RunKubernetesChecks() Report {
	report, _ := RunKubernetesChecksWithInventory()
	return report
}

// RunKubernetesChecksWithInventory collects inventory once, runs the
// Kubernetes security checks, and returns the Kubernetes inventory snapshot.
func RunKubernetesChecksWithInventory() (Report, *k8sinventory.Inventory) {
	report := NewReport()

	inv, err := inventorypkg.Collect()
	if err != nil {
		report.Add(Finding{
			ID:             "K8S000",
			Category:       "kubernetes",
			Asset:          "cluster",
			Status:         StatusError,
			Severity:       "high",
			Message:        "Unable to collect inventory required for Kubernetes checks: " + err.Error(),
			Description:    "The inventory collector failed before Kubernetes checks could run.",
			Recommendation: "Check auditor permissions and inspect the inventory collector errors.",
		})
		return report, nil
	}

	if inv == nil {
		return report, nil
	}

	checkKubernetes(&report, inv)
	return report, inv.Kubernetes
}
