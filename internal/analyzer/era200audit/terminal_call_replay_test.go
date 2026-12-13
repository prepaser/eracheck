package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestTerminalCallOutcomeReplaysCalleeSource(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "original")
	moved := filepath.Join(parent, "moved")
	files := map[string]string{
		".eracheckrc": "engine=emuera-em\nworld=closed\n",
		"vars.erh":    "#DIM USER_G\n",
		"main.erb":    "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nUSER_G=0\nCALL USER_F\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n",
		"callee.erb":  "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n",
	}
	for _, directory := range []string{root, moved} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, contents := range files {
			if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, audit, err := analyzer.AnalyzeWithOptionsSelectedAudits(root, analyzer.Options{Proofs: true, AnalysisLevel: "full"}, analyzer.AuditSelection{ProofOutcomes: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range audit.ProofOutcomes {
		outcome := &audit.ProofOutcomes[i]
		if outcome.Code == "ERA146" && outcome.Status == "emitted" {
			found = len(outcome.Dependencies) >= 3
		}
		outcome.File, err = filepath.Rel(root, outcome.File)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatalf("missing caller outcome or callee dependencies: %+v", audit.ProofOutcomes)
	}
	records := filepath.Join(parent, "outcomes.jsonl")
	if err := writeJSONLines(records, audit.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(records, root); err != nil {
		t.Fatalf("unchanged project rejected: %v", err)
	}
	if err := verifyOutcomeFile(records, moved); err != nil {
		t.Fatalf("relocated project rejected: %v", err)
	}
	changed := strings.Replace(files["callee.erb"], "1/USER_G", "2/USER_G", 1)
	if err := os.WriteFile(filepath.Join(moved, "callee.erb"), []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(records, moved); err == nil {
		t.Fatal("changed callee source was accepted")
	}
}
