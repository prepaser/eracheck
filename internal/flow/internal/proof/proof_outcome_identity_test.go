package proof

import (
	"path/filepath"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"
)

func TestProofOutcomeEvidenceRequiresExactSourceIdentity(t *testing.T) {
	root := t.TempDir()
	collector := Era200AuditCollector{}
	collector.SetSourceEvidence(root, []model.SourceFile{
		{Path: "first/main.erb", Text: "@FIRST\nRETURN\n"},
		{Path: "second/main.erb", Text: "@SECOND\nRETURN\n"},
	}, "common")
	first := collector.SourceDigest("first/main.erb")
	second := collector.SourceDigest(filepath.Join(root, "second/main.erb"))
	if len(first) != 64 || len(second) != 64 || first == second {
		t.Fatalf("source digests are not distinct: %q %q", first, second)
	}
	for _, unknown := range []string{"main.erb", "elsewhere/main.erb", filepath.Join(root, "other/first/main.erb")} {
		if collector.SourceDigest(unknown) != "" {
			t.Fatalf("suffix-only source matched: %q", unknown)
		}
	}
}

func TestProofOutcomeIdentityEscapesFields(t *testing.T) {
	collector := Era200AuditCollector{}
	claim := proofClaim{kind: flowreport.ProofCondition, code: "ERA200", expressionSource: "X:\n1"}
	at := flowir.Location{File: "colon:name.erb", Line: 1, Column: 2}
	collector.RecordProofOutcome(at, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
	collector.RecordProofOutcome(at, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
	first, second := collector.ProofOutcomes[0], collector.ProofOutcomes[1]
	if first.Identity != second.Identity || len(first.Identity) < 3 || first.Identity[:3] != "v1:" || first.CandidateID == second.CandidateID || first.Occurrence != 1 || second.Occurrence != 2 {
		t.Fatalf("unstable occurrence identity: %+v %+v", first, second)
	}
}

func TestProofOutcomeIdentityMatchesCanonicalFields(t *testing.T) {
	root := t.TempDir()
	collector := Era200AuditCollector{sourceRoot: root}
	claim := proofClaim{kind: flowreport.ProofCondition, code: "ERA200", expressionSource: "X"}
	collector.RecordProofOutcome(flowir.Location{File: filepath.Join(root, "main.erb"), Line: 2, Column: 1}, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
	if len(collector.ProofOutcomes) != 1 {
		t.Fatal("missing outcome")
	}
	want, err := model.AuditIdentity(root, model.AuditIdentityFields{File: filepath.Join(root, "main.erb"), Line: 2, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"})
	if err != nil || collector.ProofOutcomes[0].Identity != want {
		t.Fatalf("identity=%q want=%q err=%v", collector.ProofOutcomes[0].Identity, want, err)
	}
}
