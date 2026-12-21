package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/stagemetrics"
)

func TestProjectionSemanticReuseCounters(t *testing.T) {
	for _, sameFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("same-file-%t", sameFile), func(t *testing.T) {
			root := t.TempDir()
			var combined strings.Builder
			for i := range 4 {
				source := fmt.Sprintf("@USER_F%d\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG%d]\nUSER_Z=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", i, i, i)
				if sameFile {
					combined.WriteString(source)
				} else if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("unit%d.erb", i)), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if sameFile {
				if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(combined.String()), 0600); err != nil {
					t.Fatal(err)
				}
			}
			values := make(map[string]uint64)
			timer := stagemetrics.NewWithObserver(func(event stagemetrics.Event) {
				if event.Counter != "" {
					values[event.Counter] = event.Value
				}
			})
			result, audit, err := analyzeWithStages(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}, timer, true)
			if err != nil {
				t.Fatal(err)
			}
			var divisions int
			for _, d := range result.Diagnostics {
				if d.Code == "ERA146" {
					divisions++
				}
			}
			if divisions != 4 || !auditReconciled(audit) {
				t.Fatalf("diagnostics=%+v summary=%+v", result.Diagnostics, audit.ProofOutcomeSummary)
			}
			if values["projection_choices"] != 2 || values["projection_scoped_choices"] != 2 {
				t.Fatalf("expected two scoped choices: %+v", values)
			}
			if values["projection_semantic_functions_reused"] < 8 || values["projection_semantic_functions_reanalyzed"] != 0 || values["projection_semantic_full_fallbacks"] != 0 {
				t.Fatalf("missing reuse counters: %+v", values)
			}
		})
	}
}

func TestProjectionSemanticReuseSingleFunction(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("@MAIN\n")
	for i := range 20 {
		fmt.Fprintf(&source, "#DIM USER_X%d\n", i)
	}
	for i := range 20 {
		fmt.Fprintf(&source, "USER_X%d=1\n", i)
	}
	for i := range 20 {
		fmt.Fprintf(&source, "[IF FLAG%d]\nUSER_X%d=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\nUSER_X%d=0\n[ENDIF]\n", i, i, i, i)
	}
	source.WriteString("SKIPDISP 0\nPRINTV 1/USER_X0\nRETURN\n")
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	counters := make(map[string]uint64)
	timer := stagemetrics.NewWithObserver(func(event stagemetrics.Event) {
		if event.Counter != "" {
			counters[event.Counter] = event.Value
		}
	})
	result, _, err := analyzeWithStages(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}, timer, true)
	if err != nil {
		t.Fatal(err)
	}
	var divisions int
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			divisions++
		}
	}
	if divisions != 1 || counters["projection_semantic_functions_indexed"] != 1 || counters["projection_semantic_functions_reused"] != 2 || counters["projection_semantic_functions_reanalyzed"] != 0 || counters["projection_semantic_full_fallbacks"] != 0 {
		t.Fatalf("diagnostics=%+v counters=%+v", result.Diagnostics, counters)
	}
}

func TestProjectionSemanticReuseAcrossCalls(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("@USER_HELPER\nRETURN\n")
	for i := range 3 {
		fmt.Fprintf(&source, "@USER_F%d\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG%d]\nUSER_Z=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nCALL USER_HELPER\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", i, i, i)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	counters := make(map[string]uint64)
	timer := stagemetrics.NewWithObserver(func(event stagemetrics.Event) {
		if event.Counter != "" {
			counters[event.Counter] = event.Value
		}
	})
	_, _, err := analyzeWithStages(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}, timer, true)
	if err != nil {
		t.Fatal(err)
	}
	if counters["projection_semantic_functions_reused"] == 0 || counters["projection_semantic_full_fallbacks"] != 0 {
		t.Fatalf("unchanged helper was not reused: %+v", counters)
	}
}
