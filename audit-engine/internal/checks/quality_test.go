package checks

import (
	"reflect"
	"testing"
)

func qualityTestFinding() Finding {
	f := Finding{
		ID:       "TEST001",
		Source:   "native",
		Category: "compute",
		Asset:    "instance-a",
		Status:   StatusWarning,
		Severity: "medium",
		Message:  "Test finding",
	}
	applyRisk(&f)
	f.Fingerprint = stableFingerprint(f)
	return f
}

func qualityTestReport(f Finding) Report {
	r := Report{
		OverallStatus: StatusWarning,
		Summary:       Summary{Warnings: 1},
		Findings:      []Finding{f},
	}
	return r
}

func hasQualityCode(diagnostics []QualityDiagnostic, code string) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			return true
		}
	}
	return false
}

func TestValidateQualityCleanReport(t *testing.T) {
	report := NewReport()
	report.Normalize()

	diagnostics := ValidateQuality(report)
	if len(diagnostics) != 0 {
		t.Fatalf("expected no diagnostics, got: %+v", diagnostics)
	}
}

func TestValidateQualityInvalidStatus(t *testing.T) {
	f := qualityTestFinding()
	f.Status = Status("unknown")
	report := qualityTestReport(f)

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ001") {
		t.Fatalf("expected AQ001, got: %+v", diagnostics)
	}
}

func TestValidateQualityUnknownSeverity(t *testing.T) {
	f := qualityTestFinding()
	f.Severity = "vendor-risk"
	applyRisk(&f)
	report := qualityTestReport(f)

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ002") {
		t.Fatalf("expected AQ002, got: %+v", diagnostics)
	}
}

func TestValidateQualityMissingFingerprint(t *testing.T) {
	f := qualityTestFinding()
	f.Fingerprint = ""
	report := qualityTestReport(f)

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ003") {
		t.Fatalf("expected AQ003, got: %+v", diagnostics)
	}
}

func TestValidateQualityRiskMismatch(t *testing.T) {
	f := qualityTestFinding()
	wrongScore := 20
	f.RiskScore = &wrongScore
	f.RiskBand = "low"
	f.RiskPriority = "routine"
	report := qualityTestReport(f)

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ004") {
		t.Fatalf("expected AQ004, got: %+v", diagnostics)
	}
}

func TestValidateQualityAcceptsUnscoredAssessmentError(t *testing.T) {
	f := qualityTestFinding()
	f.Status = StatusError
	f.Severity = "high"
	applyRisk(&f)
	f.Fingerprint = stableFingerprint(f)

	report := Report{
		OverallStatus: StatusError,
		Summary:       Summary{Errors: 1},
		Findings:      []Finding{f},
	}

	diagnostics := ValidateQuality(report)
	if hasQualityCode(diagnostics, "AQ004") {
		t.Fatalf("correctly unscored assessment error must pass risk validation: %+v", diagnostics)
	}
}

func TestValidateQualityRejectsScoredAssessmentError(t *testing.T) {
	f := qualityTestFinding()
	f.Status = StatusError
	f.Severity = "high"
	applyRisk(&f)

	wrongScore := 70
	f.RiskScore = &wrongScore
	f.RiskBand = "very_high"
	f.RiskPriority = "urgent"

	report := Report{
		OverallStatus: StatusError,
		Summary:       Summary{Errors: 1},
		Findings:      []Finding{f},
	}

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ004") {
		t.Fatalf("expected AQ004 for scored assessment error, got: %+v", diagnostics)
	}
}

func TestValidateQualityMissingIdentityFields(t *testing.T) {
	f := qualityTestFinding()
	f.ID = ""
	f.Source = ""
	f.Category = ""
	f.Message = ""
	report := qualityTestReport(f)

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ005") {
		t.Fatalf("expected AQ005, got: %+v", diagnostics)
	}
}

func TestValidateQualityDuplicateFingerprint(t *testing.T) {
	first := qualityTestFinding()
	second := qualityTestFinding()
	second.ID = "TEST002"
	second.Asset = "instance-b"
	second.Fingerprint = first.Fingerprint
	applyRisk(&second)

	report := Report{
		OverallStatus: StatusWarning,
		Summary:       Summary{Warnings: 2},
		Findings:      []Finding{first, second},
	}

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ006") {
		t.Fatalf("expected AQ006, got: %+v", diagnostics)
	}
}

func TestValidateQualitySummaryMismatch(t *testing.T) {
	f := qualityTestFinding()
	report := qualityTestReport(f)
	report.Summary = Summary{}

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ007") {
		t.Fatalf("expected AQ007, got: %+v", diagnostics)
	}
}

func TestValidateQualityOverallStatusMismatch(t *testing.T) {
	f := qualityTestFinding()
	report := qualityTestReport(f)
	report.OverallStatus = StatusPass

	diagnostics := ValidateQuality(report)
	if !hasQualityCode(diagnostics, "AQ008") {
		t.Fatalf("expected AQ008, got: %+v", diagnostics)
	}
}

func TestValidateQualityDoesNotMutateReport(t *testing.T) {
	f := qualityTestFinding()
	report := qualityTestReport(f)

	before := report.Findings[0].RiskScore
	if before == nil {
		t.Fatal("test setup has no risk score")
	}
	beforeValue := *before

	original := report.Findings[0]
	ValidateQuality(report)

	if !reflect.DeepEqual(report.Findings[0], original) {
		t.Fatal("ValidateQuality modified the finding")
	}
	if *report.Findings[0].RiskScore != beforeValue {
		t.Fatal("ValidateQuality modified the risk score")
	}
}

func TestValidateQualityDiagnosticsAreDeterministic(t *testing.T) {
	f := qualityTestFinding()
	f.Fingerprint = ""
	f.Severity = "unknown"
	report := qualityTestReport(f)

	first := ValidateQuality(report)
	second := ValidateQuality(report)

	if !reflect.DeepEqual(first, second) {
		t.Fatalf("diagnostics are not deterministic:\nfirst=%+v\nsecond=%+v",
			first, second)
	}
}
