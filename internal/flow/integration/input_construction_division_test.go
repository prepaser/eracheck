package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestInputConstructionDivisionBoundary(t *testing.T) {
	for _, test := range []struct {
		name, engine, command string
		skipped, want         bool
	}{
		{"em skipped numeric", testEngineEM, "INPUT 1/0", true, false},
		{"em skipped second numeric", testEngineEM, "ONEINPUT 0,1/0", true, false},
		{"em skipped button", testEngineEM, "BINPUT 1/0", true, false},
		{"em numeric executes", testEngineEM, "INPUT 1/0", false, true},
		{"legacy skipped numeric", testEngine1824, "INPUT 1/0", true, true},
		{"common skipped numeric", "common", "INPUT 1/0", true, false},
		{"em skipped mouse", testEngineEM, "INPUTS TEXT,1/0", true, false},
		{"em mouse executes", testEngineEM, "INPUTS TEXT,1/0", false, true},
		{"legacy mouse is text", testEngine1824, "INPUTS TEXT,1/0", false, false},
		{"legacy unavailable string button", testEngine1824, "BINPUTS {1/0},0", false, false},
		{"common string button uncertainty", "common", "BINPUTS {1/0},0", false, false},
		{"em formatted construction", testEngineEM, "INPUTS value {1/0},0", true, true},
		{"em two formatted terms", testEngineEM, "INPUTS {1}{1/0},0", true, true},
		{"em formatted alignment", testEngineEM, "INPUTS {1/0,0},0", true, true},
		{"em formatted nested builtin", testEngineEM, "INPUTS {ABS(1/0)},0", true, true},
		{"em unresolved formatted method", testEngineEM, "INPUTS {1/0+UNKNOWN()},0", true, false},
		{"em earlier formatted failure", testEngineEM, "INPUTS {0?LOG(-1)#1}{1/0},0", true, false},
		{"em wrong string interpolation type", testEngineEM, "INPUTS %1/0%,0", true, false},
		{"legacy formatted construction", testEngine1824, "INPUTS value {1/0},0", true, true},
		{"common formatted construction", "common", "INPUTS value {1/0},0", true, true},
		{"legacy formatted after comma", testEngine1824, "INPUTS TEXT,{1/0}", true, true},
		{"em formatted after comma", testEngineEM, "INPUTS TEXT,{1/0}", true, false},
		{"common formatted after comma", "common", "INPUTS TEXT,{1/0}", true, false},
		{"formatted nonzero", testEngineEM, "INPUTS value {1/1},0", true, false},
		{"em numeric presence marker", testEngineEM, "INPUT 0,0,1/0", false, false},
		{"em nested numeric presence marker", testEngineEM, "INPUT 0,0,ABS(1/0)", false, false},
		{"legacy numeric extra construction", testEngine1824, "INPUT 0,0,1/0", true, true},
		{"common numeric presence marker", "common", "INPUT 0,0,1/0", false, false},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				prefix := "SKIPDISP 0\n"
				if test.skipped {
					prefix = "SKIPDISP 1\nNOSKIP\nSKIPDISP 0\nENDNOSKIP\n"
				}
				source := "@MAIN\n" + prefix + test.command + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				got := false
				for _, diagnostic := range result.Diagnostics {
					got = got || diagnostic.Code == "ERA146"
				}
				want := test.want
				if level == "light" && (test.name == "em numeric executes" || test.name == "em mouse executes") {
					want = false
				}
				if got != want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, want, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedInputConstructionRequiresKnownExpressionTypes(t *testing.T) {
	for _, world := range []string{"open", "closed"} {
		for _, level := range []string{"light", "full"} {
			t.Run(world+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\nSKIPDISP 1\nNOSKIP\nSKIPDISP 0\nENDNOSKIP\nINPUTS {1/0+BAD()},0\nRETURN\n@BAD\n#FUNCTIONS\nRETURNF \"text\"\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: world, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 6) {
					t.Fatalf("invalid formatted expression produced ERA146: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedInputConstructionUsesConfiguredWhitespace(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{{"YES", true}, {"NO", false}} {
		t.Run(test.value, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Whitespace includes full-width space:"+test.value+"\n"), 0600)
			source := "@MAIN\nSKIPDISP 1\nNOSKIP\nSKIPDISP 0\nENDNOSKIP\nINPUTS {1/\u30000},0\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Encoding: "utf-8", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 6); got != test.want {
				t.Fatalf("ERA146=%v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestTimedInputConstructionPreflight(t *testing.T) {
	for _, test := range []struct {
		name, engine, command string
		want                  bool
	}{
		{"missing-slot", testEngineEM, `TINPUT 10,0,,"",1/0`, false},
		{"too-few", testEngineEM, `TINPUT 1/0,`, false},
		{"wrong-type-before", testEngineEM, `TINPUT "text",0,1/0`, false},
		{"wrong-type-after", testEngineEM, `TINPUT 1/0,0,"text"`, false},
		{"unknown-call", testEngineEM, `TINPUT 10,UNKNOWN(),1/0`, false},
		{"valid-trailing-comma", testEngineEM, `TINPUT 10,0,1/0,`, true},
		{"legacy-missing-slot", testEngine1824, `TINPUT 10,0,,"",1/0`, false},
		{"legacy-extra-null", testEngine1824, `TINPUT 10,0,0,"",,1/0`, true},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\nSKIPDISP 0\n" + test.command + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 3); got != test.want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestNumericInputConstructionPreflight(t *testing.T) {
	for _, test := range []struct {
		name, engine, command string
		want                  bool
	}{
		{"unresolved-second", testEngineEM, `INPUT 1/0,UNKNOWN()`, false},
		{"unresolved-marker", testEngineEM, `INPUT 1/0,0,UNKNOWN()`, false},
		{"wrong-modern-extra-type", testEngineEM, `INPUT 1/0,"text"`, false},
		{"legacy-unchecked-extra-type", testEngine1824, `INPUT 1/0,"text"`, true},
		{"common-extra-type-disagrees", "common", `INPUT 1/0,"text"`, false},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nSKIPDISP 0\n"+test.command+"\nRETURN\n"), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 3); got != test.want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}
