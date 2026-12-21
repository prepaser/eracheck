package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
)

func TestConditionalProjectionWorkBudget(t *testing.T) {
	const correlated = "[IF FLAG]\nUSER_Z=0\n[ENDIF]\n[IF FLAG]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nPRINTV 1/USER_Z\nRETURN\n"
	for _, test := range []struct {
		name, extra string
	}{
		{"five guards", "[IF A]\nPRINTL A\n[ENDIF]\n[IF B]\nPRINTL B\n[ENDIF]\n[IF C]\nPRINTL C\n[ENDIF]\n[IF D]\nPRINTL D\n[ENDIF]\n"},
		{"large source", ";" + strings.Repeat("x", 4<<20) + "\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=1\n" + test.extra + correlated
			if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			options := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}
			config, err := frontend.ResolveConfig(root, options)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := load(root, config, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			baseline, _, err := analyzeLoaded(root, loaded, config, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range baseline.Diagnostics {
				if d.Code == "ERA146" {
					t.Fatal("baseline already reports the division")
				}
			}
			result, audit, err := AnalyzeWithOptionsAudits(root, options)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range result.Diagnostics {
				if d.Code == "ERA146" {
					if len(audit.ProofOutcomes) == 0 || audit.ProofOutcomes[0].Replay == nil {
						t.Fatal("missing proof outcomes or replay context")
					}
					replayed, err := ReplayProofOutcomes(root, "emuera-em", audit.ProofOutcomes[0].Replay)
					if err != nil {
						t.Fatal(err)
					}
					for i := range audit.ProofOutcomes {
						audit.ProofOutcomes[i].Replay = nil
					}
					if !reflect.DeepEqual(audit.ProofOutcomes, replayed) {
						t.Fatal("proof outcomes differ on replay")
					}
					return
				}
			}
			t.Fatalf("missing common division diagnostic: %+v", result.Diagnostics)
		})
	}
}

func TestConditionalProjectionKeepsUnchangedCaller(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		"main.erb": "@MAIN\nPRINTV 1/WORK()\nRETURN\n",
		"lib.erb":  "@WORK\n#FUNCTION\n[IF FLAG]\nRETURNF 0\n[ELSE]\nRETURNF 0\n[ENDIF]\n",
	}, Options{Engine: "emuera-em", AnalysisLevel: "full", Proofs: true})
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" && filepath.Base(d.File) == "main.erb" && d.Line == 2 && d.Proof != nil {
			return
		}
	}
	t.Fatalf("missing division proof in caller: %+v", result.Diagnostics)
}

func TestConditionalProjectionRequiresEveryChoice(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG]\nUSER_Z=0\n[ENDIF]\nPRINTV 1/USER_Z\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			t.Fatalf("configuration-specific diagnostic: %+v", d)
		}
	}
}

func TestProjectionKeepsIndependentProofs(t *testing.T) {
	root := t.TempDir()
	// The two complementary writes cover every FLAG configuration. The
	// unrelated division in the second function is configuration specific.
	main := "@MAIN\n#DIM USER_X\nUSER_X=1\n[IF FLAG]\nUSER_X=0\n[ENDIF]\n[IF FLAG]\n[ELSE]\nUSER_X=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n"
	main += "@HELPER\n#DIM USER_Y\nUSER_Y=1\n[IF FLAG]\nUSER_Y=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(main), 0600); err != nil {
		t.Fatal(err)
	}
	for _, grouped := range []bool{false, true} {
		if grouped {
			for i := range 12 {
				name := fmt.Sprintf("FILE_%d", i)
				src := "@" + name + "\n[IF " + name + "]\nPRINTL ok\n[ENDIF]\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, name+".erb"), []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		options := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}
		r, audit, err := AnalyzeWithOptionsAudits(root, options)
		if err != nil {
			t.Fatal(err)
		}
		var lines []int
		for _, d := range r.Diagnostics {
			if d.Code == "ERA146" {
				lines = append(lines, d.Line)
			}
		}
		if len(lines) != 1 || lines[0] != 12 || len(audit.ProofOutcomes) == 0 || !auditReconciled(audit) {
			t.Fatalf("grouped=%t diagnostics=%+v outcomes=%+v", grouped, r.Diagnostics, audit.ProofOutcomes)
		}
		replay, err := ReplayProofOutcomes(root, options.Engine, audit.ProofOutcomes[0].Replay)
		for i := range audit.ProofOutcomes {
			audit.ProofOutcomes[i].Replay = nil
		}
		if err != nil || !reflect.DeepEqual(audit.ProofOutcomes, replay) {
			t.Fatalf("replay=%+v error=%v", replay, err)
		}
	}
}

func TestConditionalProjectionIndependentFunctions(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	for i := range 20 {
		fmt.Fprintf(&source, "@USER_F%d\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG%d]\nUSER_Z=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", i, i, i)
	}
	source.WriteString("@USER_CHECK\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG0]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n")
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true}
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := load(root, config, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	groups := projectionSchedule(loaded, config)
	if len(groups) != 1 || groups[0].choices != 2 || len(groups[0].names) != 20 {
		t.Fatalf("independent functions should share two replays: %+v", groups)
	}
	result, audit, err := AnalyzeWithOptionsAudits(root, options)
	if err != nil {
		t.Fatal(err)
	}
	var divisions int
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			divisions++
		}
	}
	if divisions != 20 || !auditReconciled(audit) {
		t.Fatalf("expected 20 independently proven divisions, got %d; diagnostics=%+v", divisions, result.Diagnostics)
	}
	replay, err := ReplayProofOutcomes(root, options.Engine, audit.ProofOutcomes[0].Replay)
	for i := range audit.ProofOutcomes {
		audit.ProofOutcomes[i].Replay = nil
	}
	if err != nil || !reflect.DeepEqual(audit.ProofOutcomes, replay) {
		t.Fatalf("audit replay failed: %v", err)
	}
}

func TestConditionalProjectionIndependentGuardsInFunction(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("@MAIN\n#DIM USER_Z\nUSER_Z=1\n")
	for i := range 20 {
		if i == 0 {
			fmt.Fprintf(&source, "[IF FLAG%d]\nUSER_Z=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\nUSER_Z=0\n[ENDIF]\n", i, i)
			continue
		}
		fmt.Fprintf(&source, "[IF FLAG%d]\nPRINTL enabled\n[ENDIF]\n", i)
	}
	source.WriteString("SKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n")
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "medium", Proofs: true}
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := load(root, config, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	groups := projectionSchedule(loaded, config)
	if len(groups) != 1 || groups[0].choices != 2 || len(groups[0].names) != 20 {
		t.Fatalf("expected two shared replays for plain output and local stores, got %+v", groups)
	}
	result, audit, err := AnalyzeWithOptionsAudits(root, options)
	if err != nil {
		t.Fatal(err)
	}
	var divisions int
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			divisions++
		}
	}
	if divisions != 1 || !auditReconciled(audit) {
		t.Fatalf("expected one independently proven division, got %d; diagnostics=%+v", divisions, result.Diagnostics)
	}
}

func TestIndependentGuardDoesNotHideLaterWrite(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("@MAIN\n#DIM USER_Z\nUSER_Z=1\n[IF FIRST]\nUSER_Z=0\n[ENDIF]\n[IF FIRST]\n[ELSE]\nUSER_Z=0\n[ENDIF]\n")
	for i := range 19 {
		fmt.Fprintf(&source, "[IF FLAG%d]\nPRINTL text\n[ENDIF]\n", i)
	}
	source.WriteString("[IF FLAG18]\nUSER_Z=1\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n")
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "medium", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			t.Fatalf("reported a condition-specific division: %+v", d)
		}
	}
}

func TestConditionalProjectionDecisionCoverage(t *testing.T) {
	root := t.TempDir()
	var source strings.Builder
	source.WriteString("@MAIN\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG0]\nUSER_Z=0\n")
	for i := 1; i < 20; i++ {
		fmt.Fprintf(&source, "[ELSEIF FLAG%d]\nUSER_Z=0\n", i)
	}
	source.WriteString("[ELSE]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n")
	if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "medium", Proofs: true}
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := load(root, config, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	groups := projectionSchedule(loaded, config)
	if len(groups) != 1 || groups[0].choices != 21 {
		t.Fatalf("want 21 reachable selections, got %+v", groups)
	}
	result, audit, err := AnalyzeWithOptionsAudits(root, options)
	if err != nil {
		t.Fatal(err)
	}
	var divisions int
	for _, d := range result.Diagnostics {
		if d.Code == "ERA146" {
			divisions++
		}
	}
	if divisions != 1 || !auditReconciled(audit) {
		t.Fatalf("missing decision-proven division: %+v", result.Diagnostics)
	}
}

func TestConditionalProjectionChoosesIndependentPlan(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(fmt.Sprint(mixed), func(t *testing.T) {
			root := t.TempDir()
			var source strings.Builder
			source.WriteString("@MAIN\n#DIM USER_X\n#DIM USER_Y\n#DIM USER_Z\nUSER_X=1\nUSER_Y=1\nUSER_Z=1\n")
			for i, name := range []string{"USER_X", "USER_Y", "USER_Z"} {
				if i == 0 {
					fmt.Fprintf(&source, "[IF FLAG%d]\n%s=0\n[ENDIF]\n[IF FLAG%d]\n[ELSE]\n%s=0\n[ENDIF]\n", i, name, i, name)
					continue
				}
				fmt.Fprintf(&source, "[IF FLAG%d]\n%s=0\n[ELSE]\n%s=0\n[ENDIF]\n", i, name, name)
			}
			if mixed {
				source.WriteString("SKIPDISP 0\nPRINTV 1/(USER_X+USER_Y)\nRETURN\n")
			} else {
				source.WriteString("SKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n")
			}
			if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source.String()), 0600); err != nil {
				t.Fatal(err)
			}
			opts := Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "medium", Proofs: true}
			config, err := frontend.ResolveConfig(root, opts)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := load(root, config, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			scheduled := projectionSchedule(loaded, config)
			if mixed {
				if len(scheduled) != 1 || scheduled[0].choices != 8 {
					t.Fatalf("cross-variable output requires full combinations: %+v", scheduled)
				}
			} else if len(scheduled) != 1 || scheduled[0].choices != 2 {
				t.Fatalf("expected two shared replays: %+v", scheduled)
			}
			names, ok := frontend.ProjectionNames(loaded)
			if !ok {
				t.Fatal("guard names")
			}
			result, audit, err := AnalyzeWithOptionsAudits(root, opts)
			if err != nil {
				t.Fatal(err)
			}
			for mask := range 8 {
				choice := make(map[string]bool)
				for i, name := range names {
					choice[name] = mask&(1<<i) != 0
				}
				projected, ok := frontend.Reproject(loaded, choice)
				if !ok {
					t.Fatal("projection")
				}
				concrete, _, err := analyzeLoaded(root, projected, config, nil, true)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range result.Diagnostics {
					if d.Code != "ERA146" {
						continue
					}
					found := false
					for _, got := range concrete.Diagnostics {
						if got.Code == d.Code && got.File == d.File && got.Line == d.Line && got.Message == d.Message {
							found = true
							break
						}
					}
					if !found {
						t.Fatalf("choice %v lacks diagnosis %+v", choice, d)
					}
				}
			}
			foundDivision := false
			for _, d := range result.Diagnostics {
				if d.Code == "ERA146" {
					foundDivision = true
				}
			}
			if !foundDivision {
				t.Fatal("lost the common division diagnosis")
			}
			if !auditReconciled(audit) {
				t.Fatal("unreconciled audit")
			}
		})
	}
}
