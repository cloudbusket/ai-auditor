package serviceassessment

import "github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"

type Classification string

const (
	ClassificationApplication     Classification = "application"
	ClassificationInfrastructure  Classification = "infrastructure"
	ClassificationMonitoring      Classification = "monitoring"
	ClassificationOperatingSystem Classification = "operating_system"
	ClassificationUnknown         Classification = "unknown"
)

type Health string

const (
	HealthHealthy       Health = "healthy"
	HealthWarning       Health = "warning"
	HealthCritical      Health = "critical"
	HealthNotApplicable Health = "not_applicable"
)

type Assessment struct {
	Name           string         `json:"name"`
	Description    string         `json:"description,omitempty"`
	State          string         `json:"state"`
	SubState       string         `json:"sub_state,omitempty"`
	Enabled        bool           `json:"enabled"`
	Classification Classification `json:"classification"`
	Health         Health         `json:"health"`
	Visible        bool           `json:"visible"`
	ReviewRequired bool           `json:"review_required"`
	Reason         string         `json:"reason,omitempty"`
}

func AssessServices(services []inventory.ServiceInfo) []Assessment {
	assessments := make([]Assessment, 0, len(services))

	for _, service := range services {
		assessments = append(assessments, assessService(service))
	}

	return assessments
}
