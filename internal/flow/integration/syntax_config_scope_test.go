package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAmbiguousFullWidthSettingPreservesASCIIProofs(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"main.erb":      "@MAIN\n#DIM USER_X\nUSER_X=0\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n@OTHER\nPRINTV 1　/　0\nRETURN\n@DECL\n#DIM　OTHER_X\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("ambiguous statement produced a certain error: %+v", result.Diagnostics)
	}
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("diagnostics=%+v", result.Diagnostics)
	}
}

func TestAmbiguousDeclarationIsNotUsedAsCertainFact(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"main.erb":      "@MAIN\n#DIM　USER_X\nUSER_X=0\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("ambiguous declaration certified: %+v", result.Diagnostics)
	}
}

func TestAmbiguousGlobalDeclarationIsNotUsedAsCertainFact(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"vars.erh":      "#DIM GLOBAL USER_Y\n#DIM GLOBAL　USER_X\n",
		"main.erb":      "@MAIN\nUSER_X=0\nUSER_Y=0\nSKIPDISP 0\nPRINTV 1/USER_Y\nPRINTV 1/USER_X\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 6) || !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("ambiguous global affected the wrong name: %+v", result.Diagnostics)
	}
}

func TestUncertainMacroValueDoesNotAffectOtherFunction(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"defs.erh":      "#DEFINE MAYBE　0\n",
		"main.erb":      "@MAIN\n#DIM USER_X\nUSER_X=MAYBE\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n@OTHER\n#DIM USER_Y\nUSER_Y=0\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 5) || !hasDiagnostic(result, "ERA146", 11) {
		t.Fatalf("uncertain macro affected the wrong function: %+v", result.Diagnostics)
	}
}

func TestAmbiguousUnrelatedLocalKeepsKnownLocalFact(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"main.erb":      "@MAIN\n#DIM USER_X\n#DIM　USER_Y\nUSER_X=0\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("unrelated declaration lost fact: %+v", result.Diagnostics)
	}
}

func TestAmbiguousFunctionNameDoesNotProveTargetAbsent(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"emuera.config": "SystemAllowFullSpace:NO\n",
		"main.erb":      "@HELLO　\nRETURN\n@MAIN\nCALL HELLO\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), append([]byte{0xef, 0xbb, 0xbf}, text...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA100", 4) {
		t.Fatalf("ambiguous function name was treated as absent: %+v", result.Diagnostics)
	}
}
