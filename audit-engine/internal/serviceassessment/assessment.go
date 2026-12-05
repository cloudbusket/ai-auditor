package serviceassessment

import (
	"path/filepath"
	"strings"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/inventory"
)

func assessService(service inventory.ServiceInfo) Assessment {
	classification := classifyService(service)

	assessment := Assessment{
		Name:           service.Name,
		Description:    service.Description,
		State:          service.State,
		SubState:       service.SubState,
		Enabled:        service.Enabled,
		Classification: classification,
		Health:         determineHealth(service),
	}

	switch classification {
	case ClassificationApplication,
		ClassificationInfrastructure,
		ClassificationMonitoring:
		assessment.Visible = true

	case ClassificationOperatingSystem:
		assessment.Visible = false

	case ClassificationUnknown:
		// A locally defined unit is worth reviewing, but its unfamiliar
		// name alone is not evidence of malicious activity.
		if isLocallyDefinedUnit(service.FragmentPath) {
			assessment.Visible = true
			assessment.ReviewRequired = true
			assessment.Reason = "Locally defined service requires identification."
		}
	}

	// Serious health conditions must remain visible regardless of category.
	if assessment.Health == HealthCritical ||
		assessment.Health == HealthWarning {
		assessment.Visible = true
	}

	return assessment
}

func classifyService(service inventory.ServiceInfo) Classification {
	name := strings.ToLower(strings.TrimSuffix(service.Name, ".service"))
	name = strings.TrimSpace(name)

	switch {
	case matchesService(name, []string{
		"apache2", "nginx", "httpd", "caddy",

		"tomcat", "gunicorn", "uwsgi",
	}):
		return ClassificationApplication

	case matchesService(name, []string{
		"docker", "containerd", "ssh", "sshd",
		"google-guest-agent", "google-osconfig-agent",
		"postgresql", "mysql", "mariadb", "redis",
		"chrony", "chronyd", "named", "bind9",
		"haproxy", "keepalived", "rabbitmq-server",
		"mosquitto", "memcached",
	}):
		return ClassificationInfrastructure

	case matchesService(name, []string{
		"prometheus", "grafana-server", "node-exporter",
		"prometheus-node-exporter", "datadog-agent",
		"zabbix-agent", "zabbix-agent2",
		"wazuh-agent", "falco", "auditd",
		"filebeat", "metricbeat", "telegraf",
	}):
		return ClassificationMonitoring

	case isOperatingSystemService(name, service.FragmentPath):
		return ClassificationOperatingSystem

	default:
		return ClassificationUnknown
	}
}

func matchesService(name string, known []string) bool {
	for _, candidate := range known {
		if name == candidate {
			return true
		}

		// Support common templated or instance-based unit names.
		if strings.HasPrefix(name, candidate+"@") {
			return true
		}
	}

	return false
}

func isOperatingSystemService(name, _ string) bool {
	knownPrefixes := []string{
		"systemd-",
		"user@",
		"getty@",
		"serial-getty@",
		"modprobe@",
	}

	for _, prefix := range knownPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}

	knownServices := []string{
		"apt-daily",
		"apt-daily-upgrade",
		"unattended-upgrades",
		"cloud-init",
		"cloud-init-local",
		"cloud-config",
		"cloud-final",
	}

	return matchesService(name, knownServices)
}

func isLocallyDefinedUnit(fragmentPath string) bool {
	if fragmentPath == "" {
		return false
	}

	path := filepath.Clean(fragmentPath)

	return strings.HasPrefix(path, "/etc/systemd/system/") ||
		strings.HasPrefix(path, "/usr/local/lib/systemd/system/")
}

func determineHealth(service inventory.ServiceInfo) Health {
	state := strings.ToLower(service.State)
	subState := strings.ToLower(service.SubState)
	result := strings.ToLower(service.Result)

	if state == "failed" || subState == "failed" ||
		(result != "" && result != "success" &&
			state != "inactive" && state != "deactivating") {
		return HealthCritical
	}

	if state == "activating" && subState == "auto-restart" {
		return HealthWarning
	}

	// A successful one-shot service is not expected to remain running.
	if strings.EqualFold(service.Type, "oneshot") &&
		state == "inactive" && result == "success" {
		return HealthNotApplicable
	}

	if state == "active" {
		return HealthHealthy
	}

	// Inactive services may be timer-, socket-, or manually activated.
	// Do not assume they are unhealthy without more evidence.
	if state == "inactive" {
		return HealthNotApplicable
	}

	return HealthNotApplicable
}
