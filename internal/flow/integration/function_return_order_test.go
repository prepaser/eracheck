package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFunctionReturnTypesIndependentOfDeclarationOrder(t *testing.T) {
	caller := "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X=TEXT_VALUE()\nIF TEXT_VALUE()\nPRINTL text\nENDIF\nSIF TEXT_VALUE()\nPRINTL text\nUSER_S '= NUMBER_VALUE()\nRETURN\n"
	callees := "@TEXT_VALUE\n#FUNCTIONS\nRETURNF \"text\"\n@NUMBER_VALUE\n#FUNCTION\nRETURNF 1\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			for _, layout := range []string{"early", "late", "files"} {
				t.Run(engine+"/"+level+"/"+layout, func(t *testing.T) {
					root := t.TempDir()
					source := caller + callees
					if layout == "early" {
						source = callees + caller
					} else if layout == "files" {
						source = caller
						mustWriteFile(t, filepath.Join(root, "z.erb"), []byte(callees), 0o600)
					}
					mustWriteFile(t, filepath.Join(root, "a.erb"), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					counts := map[string]int{}
					for _, diagnostic := range result.Diagnostics {
						counts[diagnostic.Code]++
					}
					if counts["ERA148"] != 2 || counts["ERA156"] != 2 {
						t.Fatalf("diagnostics: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestAmbiguousForwardFunctionReturnRemainsUnknown(t *testing.T) {
	for name, callee := range map[string]string{
		"duplicate":   "@VALUE_FN\n#FUNCTIONS\nRETURNF \"text\"\n@VALUE_FN\n#FUNCTION\nRETURNF 1\n",
		"conditional": "[IF_FEATURE]\n@VALUE_FN\n#FUNCTIONS\nRETURNF \"text\"\n[ENDIF]\n",
		"conflicting": "@VALUE_FN\n#FUNCTIONS\n#FUNCTION\nRETURNF \"text\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_X\nUSER_X=VALUE_FN()\nRETURN\n" + callee
			result := analyzeSource(t, source, Options{})
			if hasDiagnostic(result, "ERA148", 3) {
				t.Fatalf("ambiguous return type: %+v", result.Diagnostics)
			}
		})
	}
}

func TestDuplicateFunctionReturnBetweenDeclarations(t *testing.T) {
	source := "@VALUE_FN\n#FUNCTIONS\nRETURNF \"text\"\n@MAIN\n#DIM USER_X\nUSER_X=VALUE_FN()\nRETURN\n@VALUE_FN\n#FUNCTION\nRETURNF 1\n"
	result := analyzeSource(t, source, Options{})
	if hasDiagnostic(result, "ERA148", 6) {
		t.Fatalf("ambiguous return type: %+v", result.Diagnostics)
	}
}

func TestFunctionReturnTypeWithUnrelatedEncodingAmbiguity(t *testing.T) {
	caller := "@MAIN\n#DIM USER_X\nUSER_X=VALUE_FN()\nIF VALUE_FN()\nPRINTL ok\nENDIF\nRETURN\n"
	callee := "@VALUE_FN\n#FUNCTIONS\nRETURNF \"word\"\n"
	for _, early := range []bool{false, true} {
		root := t.TempDir()
		source := caller + callee
		if early {
			source = callee + caller
		}
		mustWriteFile(t, filepath.Join(root, "a.erb"), []byte(source), 0o600)
		mustWriteFile(t, filepath.Join(root, "z.erb"), []byte("@OTHER\nCALL USER_い@NAME\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "light"})
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, diagnostic := range result.Diagnostics {
			counts[diagnostic.Code]++
		}
		if counts["ERA148"] != 1 || counts["ERA156"] != 1 {
			t.Fatalf("early=%v: %+v", early, result.Diagnostics)
		}
	}
}

func TestFunctionReturnTypeSelectedLazyProvider(t *testing.T) {
	for _, selected := range []string{"old", "selected", "uncertain"} {
		for _, early := range []bool{false, true} {
			root := t.TempDir()
			dir := filepath.Join(root, "ERB", "dialog")
			mustMkdirAll(t, dir, 0o755)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeffサブディレクトリを検索する:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "lazyloading.cfg"), []byte("dialog\n"), 0o600)
			provider := selected
			if selected == "uncertain" {
				provider = "selected"
			}
			mustWriteFile(t, filepath.Join(root, "lazyloading.dat"), []byte("DIALOG\tdialog\\"+provider+".erb\n"), 0o600)
			old := "@DIALOG\n#FUNCTION\nRETURNF 1\n"
			if selected == "uncertain" {
				old = "[IF_FEATURE]\n" + old + "[ENDIF]\n"
			}
			mustWriteFile(t, filepath.Join(dir, "old.erb"), []byte(old), 0o600)
			mustWriteFile(t, filepath.Join(dir, "selected.erb"), []byte("@DIALOG\n#FUNCTIONS\nRETURNF \"x\"\n"), 0o600)
			path := filepath.Join(dir, "zz.erb")
			if early {
				path = filepath.Join(root, "ERB", "main.erb")
			}
			mustWriteFile(t, path, []byte("@MAIN\n#DIM USER_X\nUSER_X=DIALOG()\nIF DIALOG()\nPRINTL ok\nENDIF\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "light"})
			if err != nil {
				t.Fatal(err)
			}
			counts := map[string]int{}
			for _, diagnostic := range result.Diagnostics {
				counts[diagnostic.Code]++
			}
			want := 0
			if selected == "selected" {
				want = 1
			}
			if counts["ERA148"] != want || counts["ERA156"] != want {
				t.Fatalf("provider=%s early=%v: %+v", selected, early, result.Diagnostics)
			}
		}
	}
}

func TestUnknownFunctionSetDoesNotDependOnDeclarationOrder(t *testing.T) {
	caller := "@MAIN\n#DIM USER_X\nUSER_X=VALUE_FN()\nRETURN\n"
	callee := "@VALUE_FN\n#FUNCTIONS\nRETURNF \"word\"\n"
	for _, early := range []bool{false, true} {
		root := t.TempDir()
		source := caller + callee
		if early {
			source = callee + caller
		}
		mustWriteFile(t, filepath.Join(root, "a.erb"), []byte(source), 0o600)
		mustWriteFile(t, filepath.Join(root, "z.erb"), []byte("@OTHER\nCALLF USER_い@NAME\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "light"})
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA148" {
				t.Fatalf("early=%v: %+v", early, result.Diagnostics)
			}
		}
	}
}
