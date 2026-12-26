package checks

import (
	"testing"
	"time"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func awsIAMTestAssessment(users ...cloud.AWSIAMCredentialIdentity) *cloud.AWSIAMAssessment {
	return &cloud.AWSIAMAssessment{
		Provider: cloud.ProviderAWS,
		CredentialReportCoverage: cloud.Coverage{
			Provider: cloud.ProviderAWS,
			Category: "iam_credential_report",
			Status:   cloud.CoverageCompleted,
		},
		CredentialReport: &cloud.AWSIAMCredentialReport{
			GeneratedAt: ptrTime(time.Now().UTC()),
			Freshness: cloud.AWSIAMEvidenceFreshness{
				Status: cloud.AWSIAMEvidenceFreshnessFresh,
			},
			Users: users,
		},
	}
}

func ptrTime(value time.Time) *time.Time {
	return &value
}

func TestRunAWSIAMChecksRootMFA(t *testing.T) {
	tests := []struct {
		name          string
		identity      cloud.AWSIAMCredentialIdentity
		expectedCount int
		expectedID    string
	}{
		{
			name: "root MFA disabled",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:  "<root_account>",
				ARN:       "arn:aws:iam::123456789012:root",
				MFAActive: "false",
			},
			expectedCount: 1,
			expectedID:    "AWS-IAM001",
		},
		{
			name: "root MFA enabled",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:  "<root_account>",
				ARN:       "arn:aws:iam::123456789012:root",
				MFAActive: "true",
			},
		},
		{
			name: "root identified by ARN",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:  "account-owner",
				ARN:       "arn:aws:iam::123456789012:root",
				MFAActive: "false",
			},
			expectedCount: 1,
			expectedID:    "AWS-IAM001",
		},
		{
			name: "unknown MFA state",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:  "<root_account>",
				ARN:       "arn:aws:iam::123456789012:root",
				MFAActive: "N/A",
			},
		},
		{
			name: "root marker without ARN uses fallback asset",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:  "<root_account>",
				MFAActive: "false",
			},
			expectedCount: 1,
			expectedID:    "AWS-IAM001",
		},
		{
			name: "ordinary IAM user named root",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:        "root",
				ARN:             "arn:aws:iam::123456789012:user/root",
				PasswordEnabled: "true",
				MFAActive:       "false",
			},
			expectedCount: 1,
			expectedID:    "AWS-IAM003",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewReport()
			RunAWSIAMChecks(&report, awsIAMTestAssessment(tt.identity))

			if len(report.Findings) != tt.expectedCount {
				t.Fatalf("expected %d findings, got %d: %+v",
					tt.expectedCount, len(report.Findings), report.Findings)
			}
			if tt.expectedCount > 0 {
				finding := report.Findings[0]
				if finding.ID != tt.expectedID {
					t.Errorf("expected finding %q, got %q", tt.expectedID, finding.ID)
				}
				expectedAsset := tt.identity.ARN
				expectedStatus := StatusCritical
				expectedSeverity := "critical"
				if tt.expectedID == "AWS-IAM003" {
					expectedAsset = tt.identity.UserName
					expectedStatus = StatusWarning
					expectedSeverity = "high"
				}
				if expectedAsset == "" {
					expectedAsset = "root"
				}
				if finding.Asset != expectedAsset {
					t.Errorf("expected asset %q, got %q", expectedAsset, finding.Asset)
				}
				if finding.Status != expectedStatus || finding.Severity != expectedSeverity {
					t.Errorf("unexpected MFA risk classification: %+v", finding)
				}
			}
		})
	}
}

func TestRunAWSIAMChecksRootAccessKeys(t *testing.T) {
	tests := []struct {
		name          string
		key1          string
		key2          string
		expectedCount int
	}{
		{"first key active", "true", "false", 1},
		{"second key active", "false", "true", 1},
		{"both keys active", "true", "true", 2},
		{"no active keys", "false", "false", 0},
		{"unknown key state", "N/A", "no_information", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := cloud.AWSIAMCredentialIdentity{
				UserName:         "<root_account>",
				ARN:              "arn:aws:iam::123456789012:root",
				MFAActive:        "true",
				AccessKey1Active: tt.key1,
				AccessKey2Active: tt.key2,
			}
			report := NewReport()
			RunAWSIAMChecks(&report, awsIAMTestAssessment(root))

			if len(report.Findings) != tt.expectedCount {
				t.Fatalf("expected %d findings, got %d: %+v",
					tt.expectedCount, len(report.Findings), report.Findings)
			}
			for _, finding := range report.Findings {
				if finding.ID != "AWS-IAM002" || finding.Status != StatusCritical {
					t.Errorf("unexpected root key finding: %+v", finding)
				}
			}
		})
	}
}

func TestRunAWSIAMChecksIAMUserMFA(t *testing.T) {
	tests := []struct {
		name          string
		identity      cloud.AWSIAMCredentialIdentity
		expectedCount int
	}{
		{
			name: "console user without MFA",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:        "alice",
				ARN:             "arn:aws:iam::123456789012:user/alice",
				PasswordEnabled: "true",
				MFAActive:       "false",
			},
			expectedCount: 1,
		},
		{
			name: "console user with MFA",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:        "alice",
				PasswordEnabled: "true",
				MFAActive:       "true",
			},
		},
		{
			name: "API-only user without MFA",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:         "automation",
				PasswordEnabled:  "false",
				MFAActive:        "false",
				AccessKey1Active: "true",
			},
		},
		{
			name: "unknown password state",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:        "alice",
				PasswordEnabled: "N/A",
				MFAActive:       "false",
			},
		},
		{
			name: "unknown MFA state",
			identity: cloud.AWSIAMCredentialIdentity{
				UserName:        "alice",
				PasswordEnabled: "true",
				MFAActive:       "no_information",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewReport()
			RunAWSIAMChecks(&report, awsIAMTestAssessment(tt.identity))

			if len(report.Findings) != tt.expectedCount {
				t.Fatalf("expected %d findings, got %d: %+v",
					tt.expectedCount, len(report.Findings), report.Findings)
			}
			if tt.expectedCount == 1 {
				finding := report.Findings[0]
				if finding.ID != "AWS-IAM003" ||
					finding.Status != StatusWarning || finding.Severity != "high" {
					t.Errorf("unexpected IAM user MFA finding: %+v", finding)
				}
				if finding.Asset != "alice" {
					t.Errorf("expected user asset alice, got %q", finding.Asset)
				}
			}
		})
	}
}

func TestRunAWSIAMChecksRequiresFreshCompleteEvidence(t *testing.T) {
	root := cloud.AWSIAMCredentialIdentity{
		UserName:  "<root_account>",
		ARN:       "arn:aws:iam::123456789012:root",
		MFAActive: "false",
	}

	tests := []struct {
		name   string
		mutate func(*cloud.AWSIAMAssessment)
	}{
		{
			name: "partial coverage",
			mutate: func(a *cloud.AWSIAMAssessment) {
				a.CredentialReportCoverage.Status = cloud.CoveragePartial
			},
		},
		{
			name: "stale report",
			mutate: func(a *cloud.AWSIAMAssessment) {
				a.CredentialReport.Freshness.Status = cloud.AWSIAMEvidenceFreshnessStale
			},
		},
		{
			name: "unknown freshness",
			mutate: func(a *cloud.AWSIAMAssessment) {
				a.CredentialReport.Freshness.Status = cloud.AWSIAMEvidenceFreshnessUnknown
			},
		},
		{
			name: "missing report",
			mutate: func(a *cloud.AWSIAMAssessment) {
				a.CredentialReport = nil
			},
		},
		{
			name: "wrong provider",
			mutate: func(a *cloud.AWSIAMAssessment) {
				a.Provider = cloud.ProviderGCP
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assessment := awsIAMTestAssessment(root)
			tt.mutate(assessment)

			report := NewReport()
			RunAWSIAMChecks(&report, assessment)

			if len(report.Findings) != 0 {
				t.Fatalf("expected no findings from ineligible evidence, got %+v", report.Findings)
			}
		})
	}
}
