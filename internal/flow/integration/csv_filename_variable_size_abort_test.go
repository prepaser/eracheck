package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestVariableSizeAbortFlowBounds(t *testing.T) {
	for _, test := range []struct {
		name, csv     string
		wantSmall     bool
		wantReadError bool
	}{
		{"name", "FLAGNAME,100\n{\n", false, true},
		{"terminator", "FLAGNAME,100\n}\n", false, true},
		{"main", "FLAG,100\n{\n", true, true},
		{"complete", "FLAGNAME,100\n", true, false},
		{"error_first", "{\nFLAG,100\n", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustMkdir(t, filepath.Join(root, "CSV"), 0o755)
			mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte(test.csv), 0o600)
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte("@MAIN\n#DIM USER_I\nUSER_I=100\nPRINTV FLAG:USER_I\nPRINTV FLAG:1\nPRINTV FLAG:100\nPRINTV FLAG:10000\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if hasAnyDiagnostic(result, "ERA159") != test.wantReadError || hasDiagnostic(result, "ERA138", 4) != test.wantSmall || hasDiagnostic(result, "ERA137", 6) != test.wantSmall || !hasDiagnostic(result, "ERA137", 7) || hasDiagnostic(result, "ERA137", 5) {
				t.Fatalf("diagnostics=%+v", result.Diagnostics)
			}
		})
	}
}

func TestCSVFilenameFlowKeys(t *testing.T) {
	for _, test := range []struct {
		name, engine, variable, filename string
		files                            map[string]string
		want                             bool
	}{
		{"unrelated", "emuera-em", "DAY", "DAYNAME.CSV", nil, false},
		{"canonical", "emuera-em", "DAY", "DAY.CSV", nil, true},
		{"overwrite", "emuera-em", "DAY", "DAYNAME.CSV", map[string]string{"DAY.CSV": "0,FAKE\n"}, true},
		{"item_space", "emuera-em", "ITEMPRICE", "ITEM .CSV", nil, false},
		{"item_prefix", "emuera-1824", "ITEMPRICE", " ITEM.CSV", nil, false},
		{"item_common", "common", "ITEMPRICE", "ITEM .CSV", nil, false},
		{"item_canonical", "emuera-em", "ITEMPRICE", "ITEM.CSV", nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustMkdir(t, filepath.Join(root, "CSV"), 0o755)
			for name, contents := range test.files {
				mustWriteFile(t, filepath.Join(root, "CSV", name), []byte(contents), 0o600)
			}
			value := "0,FAKE\n"
			if test.name == "overwrite" {
				value = "0,OTHER\n"
			}
			mustWriteFile(t, filepath.Join(root, "CSV", test.filename), []byte(value), 0o600)
			source := "@MAIN\nPRINTV (0?" + test.variable + ":\"FAKE\"#0)+1/0\nPRINTV 1/0+(0?" + test.variable + ":\"FAKE\"#0)\nPRINTV (0?" + test.variable + ":0#0)+1/0\nPRINTV (0?" + test.variable + ":\"FAKE\"#0)+1/1\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 2) != test.want || !hasDiagnostic(result, "ERA146", 3) || !hasDiagnostic(result, "ERA146", 4) || hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("diagnostics=%+v", result.Diagnostics)
			}
		})
	}
}

func TestCSVFilenameCustomDeclaredTable(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"CSV", "ERB"} {
		mustMkdir(t, filepath.Join(root, dir), 0o755)
	}
	mustWriteFile(t, filepath.Join(root, "CSV", "USER_A.CSV"), []byte("0,KEY\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", "vars.ERH"), []byte("#DIM USER_A,1\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "ERB", "main.ERB"), []byte("@MAIN\nPRINTV (0?USER_A:\"KEY\"#0)+1/0\nPRINTV (0?USER_A:\"MISSING\"#0)+1/0\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 2) || hasDiagnostic(result, "ERA146", 3) {
		t.Fatalf("diagnostics=%+v", result.Diagnostics)
	}
}
