package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestUnicodeByteUnpairedHighSurrogate(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		want             bool
	}{
		{"high", "UNICODE(55357)", true},
		{"low", "UNICODE(56832)", false},
		{"ascii", "UNICODE(65)", false},
		{"high character", "CHARATU(\"😀\",0)", true},
		{"low character", "CHARATU(\"😀\",1)", false},
		{"complete", "\"😀\"", false},
		{"empty", "\"\"", true},
		{"control empty", "UNICODE(0)", true},
		{"control warning", "UNICODE(127)", true},
		{"line feed", "UNICODE(10)", false},
		{"out of range", "CHARATU(\"abc\",999)", true},
		{"substring empty", "SUBSTRINGU(\"abc\",9,1)", true},
		{"substring full", "SUBSTRINGU(\"abc\",0,1)", false},
		{"substring high surrogate", "SUBSTRINGU(\"😀\",0,1)", true},
		{"paired surrogate values", "UNICODE(55357)+UNICODE(56832)", false},
		{"two empty values", "UNICODE(0)+UNICODE(0)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "\ufeff@MAIN\nSKIPDISP 0\nPRINTV UNICODEBYTE(" + test.expression + ")\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				if engine != "emuera-em" && strings.Contains(test.expression, "CHARATU") {
					continue
				}
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA178", 3); got != test.want {
					t.Fatalf("%s ERA178 = %v, want %v: %+v", engine, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}

func TestEncodeToUniComposedSurrogate(t *testing.T) {
	for _, test := range []struct {
		expression string
		want       bool
	}{
		{"UNICODE(55296)", true},
		{"UNICODE(56320)", true},
		{"UNICODE(65)", false},
		{"\"😀\"", false},
		{"CHARATU(\"😀\",0)", true},
		{"CHARATU(\"😀\",1)", true},
		{"SUBSTRINGU(\"😀\",0,1)", true},
		{"SUBSTRINGU(\"😀\",0,2)", false},
		{"UNICODE(0)", false},
		{"UNICODE(55357)+UNICODE(56832)", false},
		{"UNICODE(55357)+UNICODE(65)", true},
	} {
		t.Run(test.expression, func(t *testing.T) {
			dir := t.TempDir()
			source := "\ufeff@MAIN\nSKIPDISP 0\nPRINTV ENCODETOUNI(" + test.expression + ")\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				if engine != "emuera-em" && strings.Contains(test.expression, "CHARATU") {
					continue
				}
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA178", 3); got != test.want {
					t.Fatalf("%s ERA178 = %v, want %v: %+v", engine, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}

func TestUnicodeByteReplaceEvaluationFrontier(t *testing.T) {
	for _, test := range []struct {
		name, pattern, mode string
		unicode             bool
	}{
		{"regex fails", "[", "", false},
		{"regex succeeds", "x", "", true},
		{"literal mode", "[", ",2", true},
		{"empty pattern", "", ",2", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := "\"x\",\"" + test.pattern + "\",TOSTR(UNICODEBYTE(UNICODE(55357)))" + test.mode
			for _, statement := range []string{"PRINTS REPLACE(" + args + ")", "REPLACE " + args} {
				t.Run(statement, func(t *testing.T) {
					dir := t.TempDir()
					source := "@MAIN\nSKIPDISP 0\n" + statement + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
					for _, level := range []string{"light", "full"} {
						result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
						if err != nil {
							t.Fatal(err)
						}
						unicode := false
						for _, diagnostic := range result.Diagnostics {
							unicode = unicode || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "UNICODEBYTE")
						}
						if unicode != test.unicode {
							t.Fatalf("%s UNICODEBYTE = %v, want %v: %+v", level, unicode, test.unicode, result.Diagnostics)
						}
					}
				})
			}
		})
	}
}
