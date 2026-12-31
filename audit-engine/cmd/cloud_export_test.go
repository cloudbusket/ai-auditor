package cmd

import (
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/checks"
	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func TestCloudJSONOutputReport(t *testing.T) {
	report := checks.Report{
		AWSIAMAssessment: &cloud.AWSIAMAssessment{
			ManagedPolicies: []cloud.AWSIAMManagedPolicy{
				{
					PolicyName:       "ExamplePolicy",
					DefaultVersionID: "v2",
					Versions: []cloud.AWSIAMPolicyVersion{
						{
							VersionID: "v1",
							Document: cloud.AWSIAMPolicyDocument{
								RawDocument: "historical-document",
							},
						},
						{
							VersionID:        "v2",
							IsDefaultVersion: true,
							Document: cloud.AWSIAMPolicyDocument{
								RawDocument: "default-document",
							},
						},
					},
				},
			},
		},
	}

	t.Run("default compacts historical documents", func(t *testing.T) {
		got := cloudJSONOutputReport(report, false)
		versions := got.AWSIAMAssessment.ManagedPolicies[0].Versions

		if versions[0].Document.RawDocument != "" {
			t.Fatal("default JSON output retained a historical document")
		}
		if versions[1].Document.RawDocument != "default-document" {
			t.Fatal("default JSON output lost the default document")
		}
	})

	t.Run("opt-in preserves all documents", func(t *testing.T) {
		got := cloudJSONOutputReport(report, true)
		versions := got.AWSIAMAssessment.ManagedPolicies[0].Versions

		if versions[0].Document.RawDocument != "historical-document" {
			t.Fatal("opt-in JSON output lost a historical document")
		}
		if versions[1].Document.RawDocument != "default-document" {
			t.Fatal("opt-in JSON output lost the default document")
		}
	})

	if got := report.AWSIAMAssessment.ManagedPolicies[0].Versions[0].Document.RawDocument; got != "historical-document" {
		t.Fatalf("output selection mutated source report: %q", got)
	}
}
