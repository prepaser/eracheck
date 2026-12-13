package analyzer

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const facadeTestFile = "test.erb"

func TestPublicFacade(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte("@MAIN\nRETURN\nPRINTL dead\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(root); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeWithOptions(root, Options{World: "open"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := Rule("ERA100"); !ok || len(Rules()) == 0 || RuleTableMarkdown(Error) == "" {
		t.Fatal("rule facade returned incomplete data")
	}
	if len(BuiltinSpecs()) == 0 {
		t.Fatal("builtin facade returned incomplete data")
	}
	if _, err := AnalyzeWithOptions(filepath.Join(root, "missing"), Options{}); err == nil {
		t.Fatal("missing root was accepted")
	}
	if _, err := AnalyzeWithOptions(root, Options{Engine: "invalid"}); err == nil {
		t.Fatal("invalid engine was accepted")
	}
	for _, level := range []string{"minimal", "full"} {
		if _, err := AnalyzeWithOptions(root, Options{AnalysisLevel: level, World: "invalid"}); err == nil {
			t.Fatalf("%s accepted an invalid world", level)
		}
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, ".eracheckrc"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeWithOptions(broken, Options{}); err == nil {
		t.Fatal("invalid config was accepted")
	}
}

func TestAnalysisLevelsRunDistinctPipelineDepths(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte("@MAIN\nRETURN\nPRINTL dead\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		level    string
		warnings int
		skipped  []string
	}{
		{level: "minimal", warnings: 0, skipped: []string{"semantic", "local-flow", "static-summaries", "form-fixed-point"}},
		{level: "light", warnings: 0, skipped: []string{"local-flow", "static-summaries", "form-fixed-point"}},
		{level: "medium", warnings: 1, skipped: []string{"static-summaries", "form-fixed-point"}},
		{level: "heavy", warnings: 1, skipped: []string{"form-fixed-point"}},
		{level: "full", warnings: 1},
	}
	for _, test := range tests {
		t.Run(test.level, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, Options{AnalysisLevel: test.level})
			if err != nil {
				t.Fatal(err)
			}
			if result.Warnings != test.warnings {
				t.Fatalf("warnings = %d, want %d", result.Warnings, test.warnings)
			}
			if test.level == "full" {
				if result.Analysis != nil {
					t.Fatalf("full analysis metadata = %#v, want nil", result.Analysis)
				}
				return
			}
			if result.Analysis == nil || result.Analysis.Level != test.level {
				t.Fatalf("analysis metadata = %#v, want level %q", result.Analysis, test.level)
			}
			if got := result.Analysis.Skipped; len(got) != len(test.skipped) {
				t.Fatalf("skipped = %v, want %v", got, test.skipped)
			} else {
				for i := range got {
					if got[i] != test.skipped[i] {
						t.Fatalf("skipped = %v, want %v", got, test.skipped)
					}
				}
			}
		})
	}
}

func TestAuditFacade(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte("@MAIN\nRETURN\nPRINTL dead\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, audit, err := AnalyzeWithOptionsAudit(root, Options{World: "open"})
	if err != nil || len(audit) != 1 || audit[0].File == "" || result.Warnings != 1 {
		t.Fatalf("audit result = %+v, records = %+v, err = %v", result, audit, err)
	}
	if _, _, err := AnalyzeWithOptionsAudit(filepath.Join(root, "missing"), Options{}); err == nil {
		t.Fatal("audit accepted missing root")
	}
	if _, _, err := AnalyzeWithOptionsAudit(root, Options{Engine: "invalid"}); err == nil {
		t.Fatal("audit accepted invalid engine")
	}
	for _, level := range []string{"minimal", "full"} {
		if _, _, err := AnalyzeWithOptionsAudits(root, Options{AnalysisLevel: level, World: "invalid"}); err == nil {
			t.Fatalf("%s audit accepted an invalid world", level)
		}
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, ".eracheckrc"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AnalyzeWithOptionsAudit(broken, Options{}); err == nil {
		t.Fatal("audit accepted invalid config")
	}
}

func TestAuditFacadeIncludesSuppressedSharpEvidence(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte("[SKIPSTART]\n#UNSUPPORTED\n[SKIPEND]\n@MAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, audit, err := AnalyzeWithOptionsAudits(root, Options{World: "open"})
	if err != nil || len(audit.Suppressions) != 1 {
		t.Fatalf("audit = %#v, err = %v", audit, err)
	}
	if got := audit.Suppressions[0]; got.Code != "ERA043" || got.Reason != "skip-region" || got.ContextLine != 1 || got.Line != 2 {
		t.Fatalf("suppressed record = %#v", got)
	}
}

func TestSelectedAuditStreams(t *testing.T) {
	root := t.TempDir()
	source := "[SKIPSTART]\n#UNSUPPORTED\n[SKIPEND]\n@MAIN\n#DIM USER_X\nUSER_X=0\nIF USER_X==0\nPRINTL test\nENDIF\nIF 0\nPRINTL disabled\nENDIF\nRETURN\n@SELECTOR(ARG)\nCFLAG:ARG:76=1\nIF CFLAG:76\nPRINTL mismatch\nENDIF\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	options := Options{Proofs: true, AnalysisLevel: "full"}
	wantResult, wantAudit, err := AnalyzeWithOptionsAudits(root, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantAudit.ERA200) == 0 || len(wantAudit.Selectors) == 0 || len(wantAudit.ProofOutcomes) == 0 || len(wantAudit.Suppressions) == 0 {
		t.Fatalf("fixture did not produce audit streams: %+v", wantAudit)
	}
	for _, selection := range []AuditSelection{
		{ERA200: true},
		{Selectors: true},
		{Suppressions: true},
		{LineageSuppressions: true},
		{ProofOutcomes: true},
		{ProofOutcomeSummary: true},
		{ERA200: true, Selectors: true, Suppressions: true, LineageSuppressions: true, ProofOutcomes: true, ProofOutcomeSummary: true},
	} {
		result, audit, err := AnalyzeWithOptionsSelectedAudits(root, options, selection)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(result, wantResult) {
			t.Fatalf("selection %+v changed result", selection)
		}
		if selection.ERA200 && !reflect.DeepEqual(audit.ERA200, wantAudit.ERA200) || !selection.ERA200 && len(audit.ERA200) != 0 ||
			selection.Selectors && !reflect.DeepEqual(audit.Selectors, wantAudit.Selectors) || !selection.Selectors && len(audit.Selectors) != 0 ||
			selection.Suppressions && !reflect.DeepEqual(audit.Suppressions, wantAudit.Suppressions) || !selection.Suppressions && len(audit.Suppressions) != 0 ||
			selection.LineageSuppressions && !reflect.DeepEqual(audit.LineageSuppressions, wantAudit.LineageSuppressions) || !selection.LineageSuppressions && len(audit.LineageSuppressions) != 0 ||
			selection.ProofOutcomes && !reflect.DeepEqual(audit.ProofOutcomes, wantAudit.ProofOutcomes) || !selection.ProofOutcomes && len(audit.ProofOutcomes) != 0 ||
			selection.ProofOutcomeSummary && !reflect.DeepEqual(audit.ProofOutcomeSummary, wantAudit.ProofOutcomeSummary) || !selection.ProofOutcomeSummary && len(audit.ProofOutcomeSummary) != 0 {
			t.Fatalf("selection %+v produced unexpected audit streams: %+v", selection, audit)
		}
	}
}
