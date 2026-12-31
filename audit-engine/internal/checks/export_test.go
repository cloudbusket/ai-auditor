package checks

import (
	"testing"

	"github.com/cloudbusket/ai-auditor/audit-engine/internal/cloud"
)

func TestCompactIAMPolicyHistoryPreservesDefaultDocumentsAndSource(t *testing.T) {
	report := Report{
		AWSIAMAssessment: &cloud.AWSIAMAssessment{
			ManagedPolicies: []cloud.AWSIAMManagedPolicy{
				{
					PolicyName:       "ExamplePolicy",
					DefaultVersionID: "v2",
					Versions: []cloud.AWSIAMPolicyVersion{
						{
							VersionID: "v1",
							Document: cloud.AWSIAMPolicyDocument{
								RawDocument: "historical-raw",
								Document:    "historical-decoded",
							},
						},
						{
							VersionID:        "v2",
							IsDefaultVersion: true,
							Document: cloud.AWSIAMPolicyDocument{
								RawDocument: "default-raw",
								Document:    "default-decoded",
							},
						},
						{
							VersionID:        "v3",
							IsDefaultVersion: true,
							Document: cloud.AWSIAMPolicyDocument{
								RawDocument: "marked-default-raw",
								Document:    "marked-default-decoded",
							},
						},
					},
				},
			},
		},
	}

	compact := CompactIAMPolicyHistory(report)
	versions := compact.AWSIAMAssessment.ManagedPolicies[0].Versions

	if versions[0].Document.RawDocument != "" || versions[0].Document.Document != "" {
		t.Fatal("non-default historical document was not compacted")
	}
	if versions[1].Document.RawDocument != "default-raw" ||
		versions[1].Document.Document != "default-decoded" {
		t.Fatal("version matching DefaultVersionID lost its document")
	}
	if versions[2].Document.RawDocument != "marked-default-raw" ||
		versions[2].Document.Document != "marked-default-decoded" {
		t.Fatal("version marked as default lost its document")
	}

	// Verify version metadata is retained.
	if versions[0].VersionID != "v1" || versions[0].IsDefaultVersion {
		t.Fatal("historical version metadata was changed")
	}

	// Verify the original report was not modified.
	original := report.AWSIAMAssessment.ManagedPolicies[0].Versions
	if original[0].Document.RawDocument != "historical-raw" ||
		original[0].Document.Document != "historical-decoded" {
		t.Fatal("compaction modified the source report")
	}
}
