package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLLiteralProofAndOmissionOrder(t *testing.T) {
	tests := []struct {
		name, call   string
		want, reject []string
	}{
		{"invalid text", "XML_GET(\"<r>\ufffe</r>\", \"/r\", 1/USER_X)", []string{"ERA178"}, []string{"ERA146"}},
		{"invalid instruction", "XML_GET(\"<?p \x01?><r/>\", \"/r\", 1/USER_X)", []string{"ERA178"}, []string{"ERA146"}},
		{"invalid xml space", `XML_GET("<r xml:space='foo'/>", "/r", 1/USER_X)`, []string{"ERA178"}, []string{"ERA146"}},
		{"valid xml space", `XML_GET("<r xml:space='preserve'/>", "/r", 1/USER_X)`, []string{"ERA146"}, []string{"ERA178"}},
		{"valid reference", "XML_GET(\"<r>&#xFFFE;</r>\", \"/r\", 1/USER_X)", []string{"ERA146"}, []string{"ERA178"}},
		{"native version", "XML_GET(\"<?xml version='1.00'?><r/>\", \"/r\", 1/USER_X)", []string{"ERA146"}, []string{"ERA178"}},
		{"empty selection", "XML_GET(\"<r/>\", \"/r/@a\", , 1)", []string{"ERA178"}, nil},
		{"empty attribute root", "XML_GET(\"<r/>\", \"/missing/@a\", , 1)", []string{"ERA178"}, nil},
		{"empty nested path", "XML_GET(\"<r/>\", \"/r/child/@a\", , 1)", []string{"ERA178"}, nil},
		{"selected attribute", "XML_GET(\"<r a='1'/>\", \"/r/@a\", , 1)", []string{"ERA178"}, nil},
		{"variable style", "XML_GET(\"<r/>\", \"/r/@a\", , USER_X)", []string{"ERA178"}, nil},
		{"invalid XPath", "XML_GET(\"<r/>\", \"/[\", , 1)", []string{"ERA178"}, nil},
		{"faulting style", "XML_GET(\"<r/>\", \"/r\", , 1/0)", []string{"ERA146"}, []string{"ERA178"}},
		{"faulting style variable", "XML_GET(\"<r/>\", \"/r\", , 1/USER_X)", []string{"ERA146"}, []string{"ERA178"}},
		{"nested faulting style", "1 + XML_GET(\"<r/>\", \"/r\", , 1/USER_X)", []string{"ERA146"}, []string{"ERA178"}},
		{"short-circuited style", "0 && XML_GET(\"<r/>\", \"/r\", , 1/USER_X)", nil, []string{"ERA146", "ERA178"}},
		{"invalid document before style", "XML_GET(\"<r>\", \"/r\", , 1/USER_X)", []string{"ERA178"}, []string{"ERA146"}},
		{"unknown resource before style", "XML_GET(12345, \"/r\", , 1/USER_X)", nil, []string{"ERA146", "ERA178"}},
		{"invalid XPath before style", "XML_GET(\"<r/>\", \"/[\", , 1/USER_X)", []string{"ERA178"}, []string{"ERA146"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_X\nUSER_X = 0\nUSER_N = " + test.call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, code := range test.want {
				if !hasDiagnostic(result, code, 5) {
					t.Errorf("missing %s: %+v", code, result.Diagnostics)
				}
			}
			for _, code := range test.reject {
				if hasDiagnostic(result, code, 5) {
					t.Errorf("unexpected %s: %+v", code, result.Diagnostics)
				}
			}
			if test.name == "invalid XPath" {
				for _, diagnostic := range result.Diagnostics {
					if strings.Contains(diagnostic.Message, "cannot be omitted") {
						t.Errorf("omission reported before invalid XPath: %+v", result.Diagnostics)
					}
				}
			}
		})
	}
}

func TestXMLSpaceStopsEvaluation(t *testing.T) {
	for _, test := range []struct {
		name, document string
		wantDivision   bool
	}{
		{"invalid", `<r xml:space='foo'/>`, false},
		{"valid", `<r xml:space='preserve'/>`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV XML_GET(\"" + test.document + "\",\"/r\",++USER_X,4)\nIF USER_X!=0\nPRINTV 1/0\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 6); got != test.wantDivision {
				t.Fatalf("division diagnostic = %v, want %v: %+v", got, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetByNameOmissionRequiresExistingDocument(t *testing.T) {
	for _, present := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "present"}[present], func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n"
			if present {
				source += "USER_N = XML_DOCUMENT(\"db\", \"<r/>\")\n"
			}
			line := strings.Count(source, "\n") + 1
			source += "USER_N = XML_GET_BYNAME(\"db\", \"/r/@a\", , 1)\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA178", line); got != present {
				t.Fatalf("ERA178 = %v, want %v: %+v", got, present, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetEmptySelectionOmissionAtEachAnalysisLevel(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\nUSER_N = XML_GET(\"<r/>\", \"/r/@a\", , 1)\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	for _, level := range []string{"light", "medium", "full"} {
		t.Run(level, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA178", 3) {
				t.Fatalf("missing omitted-output diagnostic: %+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLGetEmptySelectionWithKnownStringOperands(t *testing.T) {
	tests := []struct {
		name, declarations, document, path string
	}{
		{"constant operands", "#DIMS CONST USER_XML = \"<r/>\"\n#DIMS CONST USER_PATH = \"/r/@a\"\n", "USER_XML", "USER_PATH"},
		{"mutable document", "#DIMS USER_XML\nUSER_XML '= \"<r/>\"\n", "USER_XML", "\"/r/@a\""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n" + test.declarations
			line := strings.Count(source, "\n") + 1
			source += "USER_N = XML_GET(" + test.document + ", " + test.path + ", , 1)\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA178", line) {
				t.Fatalf("missing omitted-output diagnostic: %+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLGetOmittedOutputWithGlobalConstantStyle(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CONST USER_STYLE = 1\n"), 0o600)
	source := "@MAIN\n#DIM USER_N\nUSER_N = XML_GET(\"<r/>\", \"/r/@a\", , USER_STYLE)\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA178", 3) {
		t.Fatalf("missing omitted-output diagnostic: %+v", result.Diagnostics)
	}
}

func TestXMLGetRetainedNilStylePrecedesSelector(t *testing.T) {
	for _, selector := range []string{"0", "1", "USER_S"} {
		t.Run(selector, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIMS USER_S,2\nUSER_N = XML_GET(\"<r/>\", \"/r\", " + selector + ",,)\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			var messages []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
					messages = append(messages, diagnostic.Message)
				}
			}
			if len(messages) != 1 || !strings.Contains(messages[0], "argument 4") {
				t.Fatalf("messages = %v, diagnostics = %+v", messages, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetOmittedOutputStyleFaultReductionModes(t *testing.T) {
	tests := []struct {
		name, call string
		want       string
	}{
		{"literal", `XML_GET("<r/>", "/r", , 1/0)`, "ERA146"},
		{"variable", `XML_GET("<r/>", "/r", , 1/USER_X)`, "ERA146"},
		{"invalid document", `XML_GET("<r>", "/r", , 1/USER_X)`, "ERA178"},
		{"invalid XPath", `XML_GET("<r/>", "/[", , 1/USER_X)`, "ERA178"},
		{"unknown resource", `XML_GET(12345, "/r", , 1/USER_X)`, ""},
		{"short circuit", `0 && XML_GET("<r/>", "/r", , 1/USER_X)`, ""},
	}
	for _, reduction := range []string{"YES", "NO"} {
		for _, test := range tests {
			t.Run(reduction+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_N\n#DIM USER_X\nUSER_X = 0\nUSER_N = " + test.call + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				var relevant []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 5 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178") {
						relevant = append(relevant, diagnostic.Code)
					}
				}
				if test.want == "" && len(relevant) != 0 || test.want != "" && (len(relevant) != 1 || relevant[0] != test.want) {
					t.Fatalf("diagnostics = %v, want %q: %+v", relevant, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestXMLGetOmittedStyleLoadReductionInDeadRegion(t *testing.T) {
	for _, reduction := range []string{"YES", "NO"} {
		t.Run(reduction, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\nIF 0\nUSER_N = XML_GET(\"<r/>\", \"/r\", , 1/0)\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 4 && diagnostic.Code == "ERA146" {
					count++
				}
				if diagnostic.Line == 4 && diagnostic.Code == "ERA178" {
					t.Fatalf("unreachable output omission reported: %+v", result.Diagnostics)
				}
			}
			want := 0
			if reduction == "YES" {
				want = 1
			}
			if count != want {
				t.Fatalf("ERA146 count = %d, want %d: %+v", count, want, result.Diagnostics)
			}
		})
	}
}

func TestRawStringLoadReductionInDeadRegion(t *testing.T) {
	for _, reduction := range []string{"YES", "NO"} {
		for _, formatted := range []bool{false, true} {
			name := reduction + "/literal"
			value := "TOSTR(1/0)"
			if formatted {
				name, value = reduction+"/formatted", "{1/0}"
			}
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				source := "@MAIN\n#DIMS USER_S\nIF 0\nUSER_S = " + value + "\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Line == 4 && diagnostic.Code == "ERA146" {
						count++
					}
				}
				want := 0
				if reduction == "YES" && formatted {
					want = 1
				}
				if count != want {
					t.Fatalf("ERA146 count = %d, want %d: %+v", count, want, result.Diagnostics)
				}
			})
		}
	}
}
