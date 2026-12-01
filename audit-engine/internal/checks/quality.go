package checks

import (
	"fmt"
	"sort"
	"strings"
)

// QualityDiagnostic describes a report-quality problem.
// These diagnostics are separate from security findings and scores.
type QualityDiagnostic struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Message     string `json:"message"`
}

// ValidateQuality inspects a report without modifying it.
func ValidateQuality(report Report) []QualityDiagnostic {
	diagnostics := make([]QualityDiagnostic, 0)

	add := func(code, severity, fingerprint, message string) {
		diagnostics = append(diagnostics, QualityDiagnostic{
			Code:        code,
			Severity:    severity,
			Fingerprint: fingerprint,
			Message:     message,
		})
	}

	expectedSummary := Summary{}
	expectedOverall := StatusPass
	fingerprintCounts := make(map[string]int)

	for _, finding := range report.Findings {
		fp := strings.TrimSpace(finding.Fingerprint)

		// AQ001: Invalid finding status.
		switch finding.Status {
		case StatusPass, StatusWarning, StatusCritical, StatusError:
		default:
			add("AQ001", "error", fp,
				fmt.Sprintf("Invalid finding status %q", finding.Status))
		}

		// AQ002: Unknown severity.
		if _, known := severityRank(finding.Severity); !known {
			add("AQ002", "warning", fp,
				fmt.Sprintf("Unknown severity %q", finding.Severity))
		}

		// AQ003: Missing fingerprint.
		if fp == "" {
			add("AQ003", "error", "",
				fmt.Sprintf("Finding %q has no fingerprint", finding.ID))
		} else {
			fingerprintCounts[fp]++
		}

		// AQ004: Risk metadata must agree with normalized severity.
		expectedFinding := finding
		expectedFinding.Severity = normalizeSeverity(expectedFinding.Severity)
		applyRisk(&expectedFinding)

		expectedScore := "unclassified"
		actualScore := "unclassified"

		if expectedFinding.RiskScore != nil {
			expectedScore = fmt.Sprintf("%d", *expectedFinding.RiskScore)
		}
		if finding.RiskScore != nil {
			actualScore = fmt.Sprintf("%d", *finding.RiskScore)
		}

		scoreMismatch := expectedScore != actualScore
		if scoreMismatch ||
			expectedFinding.RiskBand != finding.RiskBand ||
			expectedFinding.RiskPriority != finding.RiskPriority {
			add("AQ004", "error", fp,
				fmt.Sprintf(
					"Risk metadata inconsistent with severity %q: expected score=%s band=%q priority=%q; actual score=%s band=%q priority=%q",
					finding.Severity,
					expectedScore,
					expectedFinding.RiskBand,
					expectedFinding.RiskPriority,
					actualScore,
					finding.RiskBand,
					finding.RiskPriority,
				))
		}

		// AQ005: Required identity/content fields.
		missing := make([]string, 0, 4)

		if strings.TrimSpace(finding.ID) == "" {
			missing = append(missing, "id")
		}
		if strings.TrimSpace(finding.Source) == "" {
			missing = append(missing, "source")
		}
		if strings.TrimSpace(finding.Category) == "" {
			missing = append(missing, "category")
		}
		if strings.TrimSpace(finding.Message) == "" {
			missing = append(missing, "message")
		}

		if len(missing) > 0 {
			add("AQ005", "warning", fp,
				"Missing finding fields: "+strings.Join(missing, ", "))
		}

		// Expected summary and overall status.
		switch finding.Status {
		case StatusPass:
			expectedSummary.Passed++
		case StatusWarning:
			expectedSummary.Warnings++
		case StatusCritical:
			expectedSummary.Critical++
		case StatusError:
			expectedSummary.Errors++
		}

		switch finding.Status {
		case StatusError:
			expectedOverall = StatusError
		case StatusCritical:
			if expectedOverall != StatusError {
				expectedOverall = StatusCritical
			}
		case StatusWarning:
			if expectedOverall == StatusPass {
				expectedOverall = StatusWarning
			}
		}
	}

	// AQ006: Duplicate fingerprints.
	for fp, count := range fingerprintCounts {
		if count > 1 {
			add("AQ006", "error", fp,
				fmt.Sprintf("Fingerprint occurs %d times", count))
		}
	}

	// AQ007: Summary mismatch.
	if report.Summary != expectedSummary {
		add("AQ007", "warning", "",
			fmt.Sprintf("Summary mismatch: expected %+v, actual %+v",
				expectedSummary, report.Summary))
	}

	// AQ008: Overall status mismatch.
	if report.OverallStatus != expectedOverall {
		add("AQ008", "warning", "",
			fmt.Sprintf("Overall status mismatch: expected %q, actual %q",
				expectedOverall, report.OverallStatus))
	}

	// Deterministic output ordering.
	sort.Slice(diagnostics, func(i, j int) bool {
		a, b := diagnostics[i], diagnostics[j]

		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Message < b.Message
	})

	return diagnostics
}
