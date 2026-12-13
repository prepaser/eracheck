package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestCaseSensitiveDeadBranchDoesNotReportZeroDivisor(t *testing.T) {
	for _, test := range []struct {
		name, assignments string
		wantError         bool
	}{
		{"dead", "USER_V = 0\nuser_v = 1\n", false},
		{"live", "USER_V = 1\nuser_v = 0\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, source := range map[string]string{
				"emuera.config": "Ignore case:NO\n",
				"global.ERH":    "#DIM USER_V\n#DIM user_v\n#DIM USER_D\n",
				"main.ERB":      "@MAIN\n" + test.assignments + "USER_D = 0\nIF user_v == 0\nPRINTV 1 / USER_D\nENDIF\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", 6); got != test.wantError {
				t.Fatalf("zero divisor = %v, want %v: %#v", got, test.wantError, result.Diagnostics)
			}
		})
	}
}

func TestCaseSensitiveAbstractIndexUsesExactGlobalArray(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"emuera.config": "Ignore case:NO\n",
		"global.ERH":    "#DIM foo,2\n#DIM FOO,1000\n#DIM USER_X\n",
		"main.ERB":      "@MAIN\nFOO:999 = 1\nfoo:999 = 1\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA138")
	var upper, lower bool
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "ERA138" {
			continue
		}
		if strings.Contains(diagnostic.Message, "declared FOO") {
			upper = true
		}
		if strings.Contains(diagnostic.Message, "declared foo") {
			lower = true
		}
	}
	if upper || !lower {
		t.Fatalf("exact array bounds = upper:%v lower:%v diagnostics:%#v", upper, lower, result.Diagnostics)
	}
}

func TestCaseSensitiveLocalArrayDeclarationsKeepIdentity(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte("@MAIN\n#DIM foo,2\n#DIM FOO,1000\nFOO:999 = 1\nfoo:999 = 1\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var upper, lower bool
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "ERA138" {
			continue
		}
		upper = upper || strings.Contains(diagnostic.Message, "declared FOO")
		lower = lower || strings.Contains(diagnostic.Message, "declared foo")
	}
	if upper || !lower {
		t.Fatalf("local exact array bounds = upper:%v lower:%v diagnostics:%#v", upper, lower, result.Diagnostics)
	}
}

func TestCaseSensitiveCallCycleKeepsExactFunctionName(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\nCALL foo\nRETURN\n@foo\nCALL foo\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA205", 4) {
		t.Fatalf("exact recursion cycle was not reported: %#v", result.Diagnostics)
	}
}
