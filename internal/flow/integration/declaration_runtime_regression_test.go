package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDeclarationModifierRuntimeMatching(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL GLOBAL USER_A\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("\ufeff@MAIN\n#DIM dynamıc\n#DIM ſTATIC\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasAnyDiagnostic(result, "ERA170") {
		t.Fatalf("valid modifiers or names rejected: %+v", result.Diagnostics)
	}
	common := analyzeSource(t, "@MAIN\n#DIM static\nRETURN\n", model.Config{Engine: "common"})
	if hasAnyDiagnostic(common, "ERA170") {
		t.Fatalf("culture-dependent modifier produced a definite error: %+v", common.Diagnostics)
	}
}

func TestMixedCaseDeclarationRuntimeDispatch(t *testing.T) {
	const source = "@MAIN\n#dims USER_A = 1\n#dimS USER_B = \"x\"\nRETURN\n"
	for _, test := range []struct {
		engine                   string
		wrongNumber, wrongString bool
	}{
		{testEngineEM, false, true},
		{"emuera-1824", true, false},
		{"common", false, false},
	} {
		t.Run(test.engine, func(t *testing.T) {
			result := analyzeSource(t, source, model.Config{Engine: test.engine})
			if got := hasDiagnostic(result, "ERA170", 2); got != test.wrongNumber {
				t.Errorf("numeric initializer diagnostic = %v: %+v", got, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA170", 3); got != test.wrongString {
				t.Errorf("string initializer diagnostic = %v: %+v", got, result.Diagnostics)
			}
		})
	}
}

func TestUnicodeSharpDirectiveUsesRuntimeComparison(t *testing.T) {
	for _, directive := range []string{"#dıms USER_A = \"x\"", "#localſize 2"} {
		t.Run(directive, func(t *testing.T) {
			source := "\ufeff@MAIN\n" + directive + "\nRETURN\n"
			modern := analyzeSource(t, source, model.Config{Engine: testEngineEM})
			if !hasDiagnostic(modern, "ERA043", 2) || hasDiagnostic(modern, "ERA170", 2) {
				t.Fatalf("modern directive was not ignored: %+v", modern.Diagnostics)
			}
			common := analyzeSource(t, source, model.Config{Engine: "common"})
			if hasDiagnostic(common, "ERA170", 2) {
				t.Fatalf("ambiguous directive produced a definite declaration error: %+v", common.Diagnostics)
			}
		})
	}
	control := analyzeSource(t, "@MAIN\n#dims USER_A = \"x\"\nRETURN\n", model.Config{Engine: testEngineEM})
	if !hasDiagnostic(control, "ERA170", 2) || hasDiagnostic(control, "ERA043", 2) {
		t.Fatalf("valid mixed-case sharp was not dispatched as numeric: %+v", control.Diagnostics)
	}
}

func TestMixedCaseLocalSizeRuntimeDispatch(t *testing.T) {
	root := t.TempDir()
	mustMkdirAll(t, filepath.Join(root, "ERB"), 0o700)
	mustMkdirAll(t, filepath.Join(root, "CSV"), 0o700)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("LOCAL,10\nLOCALS,10\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte("@MAIN\n#localsize 2\nLOCAL:2 = 1\nLOCALS:2 = \"x\"\nRETURN\n"), 0o600)
	for _, test := range []struct {
		engine        string
		local, locals bool
	}{
		{testEngineEM, false, true},
		{"emuera-1824", true, false},
		{"common", false, false},
	} {
		t.Run(test.engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA138", 3); got != test.local {
				t.Errorf("LOCAL bounds diagnostic = %v: %+v", got, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA138", 4); got != test.locals {
				t.Errorf("LOCALS bounds diagnostic = %v: %+v", got, result.Diagnostics)
			}
		})
	}
}

func TestMixedCaseLocalSizeWithUncertainFunctionCase(t *testing.T) {
	root := t.TempDir()
	mustMkdirAll(t, filepath.Join(root, "ERB"), 0o700)
	mustMkdirAll(t, filepath.Join(root, "CSV"), 0o700)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("LOCAL,10\nLOCALS,10\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Do not ignore case for functions and attributes:YES\nCompatiFunctionNoignoreCase:YES\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte("@MAIN\n#LOCALSSIZE 2\n#localsize 5\nLOCALS:3 = \"x\"\nRETURN\n"), 0o600)
	for _, test := range []struct {
		engine string
		want   bool
	}{{testEngineEM, false}, {"emuera-1824", true}, {"common", false}} {
		t.Run(test.engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA138", 4); got != test.want {
				t.Errorf("LOCALS bounds diagnostic = %v: %+v", got, result.Diagnostics)
			}
		})
	}
	for _, variant := range []struct {
		name, source string
		line         int
		em, legacy   bool
	}{
		{"localssize", "@MAIN\n#LOCALSSIZE 2\n#localssize 5\nLOCALS:3 = \"x\"\nRETURN\n", 4, false, true},
		{"dim", "@MAIN\n#dim USER_A,2\nPRINTV USER_A:2\nRETURN\n", 3, true, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(variant.source), 0o600)
			for _, test := range []struct {
				engine string
				want   bool
			}{{testEngineEM, variant.em}, {"emuera-1824", variant.legacy}, {"common", false}} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA138", variant.line); got != test.want {
					t.Errorf("%s bounds diagnostic = %v: %+v", test.engine, got, result.Diagnostics)
				}
			}
		})
	}
}

func TestMixedCaseDeclarationRetainsSharedFaults(t *testing.T) {
	for _, initializer := range []struct {
		source, code string
	}{{"1/0", "ERA170"}, {"SQRT(-1)", "ERA178"}} {
		t.Run(initializer.source, func(t *testing.T) {
			result := analyzeSource(t, "@MAIN\n#dims USER_A = "+initializer.source+"\nRETURN\n", model.Config{Engine: "common"})
			if !hasDiagnostic(result, initializer.code, 2) {
				t.Fatalf("shared fault %s missing: %+v", initializer.code, result.Diagnostics)
			}
		})
	}
}

func TestDeclarationFailureFrontier(t *testing.T) {
	for _, test := range []struct {
		name, declaration, want string
		absent                  []string
	}{
		{"dimension before initializer", "#DIM USER_A,0 = 1/0", "ERA151", []string{"ERA170"}},
		{"modifier before dimension", "#DIM DYNAMIC STATIC USER_A,SQRT(-1)", "ERA170", []string{"ERA178"}},
		{"dimension before method", "#DIM USER_A,0 = SQRT(-1)", "ERA151", []string{"ERA178"}},
		{"dimension before later dimension", "#DIM USER_A,0,SQRT(-1)", "ERA151", []string{"ERA178"}},
		{"nested dimension before failure", "#DIM USER_A, MAX(1, 2), 0, SQRT(-1)", "ERA151", []string{"ERA178"}},
		{"nested reached dimension", "#DIM USER_A, MAX(1, 2), SQRT(-1), 0", "ERA178", nil},
		{"later dimension before total size", "#DIM USER_A,1000,2000,1/0", "ERA151", []string{"ERA170"}},
		{"initializer count before reduction", "#DIM USER_A,1 = 0,SQRT(-1)", "ERA170", []string{"ERA178"}},
		{"valid dimension reaches initializer", "#DIM USER_A,1 = SQRT(-1)", "ERA178", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSource(t, "@MAIN\n"+test.declaration+"\nRETURN\n", model.Config{Engine: testEngineEM})
			if !hasDiagnostic(result, test.want, 2) {
				t.Errorf("missing %s: %+v", test.want, result.Diagnostics)
			}
			for _, code := range test.absent {
				if hasDiagnostic(result, code, 2) {
					t.Errorf("unreachable %s: %+v", code, result.Diagnostics)
				}
			}
		})
	}
}
