package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"os"
	"path/filepath"
	"testing"
)

func TestCaseSensitiveNamedGetterUsesExactScalar(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM v\nv = 1\nIF v == 1\nPRINTL direct\nENDIF\nIF GETVAR(\"v\") == 1\nPRINTL dead\nENDIF\n"
	for name, data := range map[string][]byte{
		"emuera.config": []byte("\ufeff大文字小文字の違いを無視する:NO\n"),
		"main.ERB":      []byte(source),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 4) || !hasDiagnostic(result, "ERA200", 7) {
		t.Fatalf("exact GETVAR condition was not proven true: %#v", result.Diagnostics)
	}
}

func TestCaseSensitiveNamedGetterUsesMatchingArrayDeclaration(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM USER_V, 2\n#DIM user_v, 100\nUSER_V:1 = 1\nuser_v:99 = 2\nIF GETVAR(\"USER_V:1\") == 1\nPRINTL dead\nENDIF\nIF GETVAR(\"user_v:99\") == 2\nPRINTL dead\nENDIF\n"
	for name, data := range map[string][]byte{
		"emuera.config": []byte("\ufeff大文字小文字の違いを無視する:NO\n"),
		"main.ERB":      []byte(source),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 6) || !hasDiagnostic(result, "ERA200", 9) {
		t.Fatalf("case-sensitive GETVAR arrays were not proven: %#v", result.Diagnostics)
	}
}

func TestCommonFoldWithholdsDivergentUnicodeNames(t *testing.T) {
	dir := t.TempDir()
	source := "\ufeff@MAIN\n#DIM XS\n#DIM Xſ\n#DIM XI\n#DIM Xı\nXS = 1\nXſ = 2\nXI = 3\nXı = 4\n"
	for name, data := range map[string][]byte{
		"emuera.config": []byte("\ufeff大文字小文字の違いを無視する:YES\n"),
		"main.ERB":      []byte(source),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA130" {
			t.Fatalf("common fold merged divergent Unicode names: %#v", result.Diagnostics)
		}
	}
}
