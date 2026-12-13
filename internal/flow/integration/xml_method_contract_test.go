package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestXMLLiteralRuntimeContracts(t *testing.T) {
	tests := []struct {
		name string
		call string
	}{
		{"get xpath", `USER_N = XML_GET("<root/>", "[")`},
		{"get document", `USER_N = XML_GET("<", "/root")`},
		{"set xpath", `USER_N = XML_SET("<root/>", "[", "x")`},
		{"add xpath", `USER_N = XML_ADDNODE("<root/>", "[", "<x/>")`},
		{"remove xpath", `USER_N = XML_REMOVENODE("<root/>", "[")`},
		{"replace payload", `USER_N = XML_REPLACE("missing", "[")`},
		{"get zero selector", `USER_N = XML_GET("<root/>", "/root", 0)`},
		{"get middle omission", `USER_N = XML_GET("<root/>", "/root", , 1)`},
		{"set middle omission", `USER_N = XML_SET("<root/>", "/root", "x", , 1)`},
		{"add middle omission", `USER_N = XML_ADDNODE("<root/>", "/root", "<x/>", , 1)`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n" + test.call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, level := range []string{"light", "medium", "full"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA178", 3) {
					t.Fatalf("%s did not report ERA178: %+v", level, result.Diagnostics)
				}
			}
		})
	}
}

func TestXMLAddNodePayloadCheckRequiresSelectedInlineNode(t *testing.T) {
	for _, path := range []string{"/root", "/missing"} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\n#DIMS USER_XML\nUSER_XML '= \"<root/>\"\nUSER_N = XML_ADDNODE(USER_XML, \"" + path + "\", \"[\")\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		want := path == "/root"
		if got := hasDiagnostic(result, "ERA178", 5); got != want {
			t.Fatalf("path=%q: ERA178=%t, want %t: %+v", path, got, want, result.Diagnostics)
		}
	}
}

func TestXMLTrackedMutationFailures(t *testing.T) {
	for _, test := range []struct {
		name, value, call string
		want              bool
	}{
		{"attribute space", "a b", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, true},
		{"attribute empty", "", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, true},
		{"attribute missing local name", "a:", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, true},
		{"attribute digit", "1abc", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, false},
		{"attribute nonbreaking space", "a\u00a0", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, true},
		{"attribute supplementary character", "a😀", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, true},
		{"attribute Korean", "가", `XML_ADDATTRIBUTE(USER_XML,"/root",USER_TEXT,"v")`, false},
		{"attribute absent", "a b", `XML_ADDATTRIBUTE(USER_XML,"/missing",USER_TEXT,"v")`, false},
		{"node payload", "<", `XML_ADDNODE(USER_XML,"/root",USER_TEXT)`, true},
		{"node absent", "<", `XML_ADDNODE(USER_XML,"/missing",USER_TEXT)`, false},
		{"content", "<", `XML_SET(USER_XML,"/root",USER_TEXT,0,2)`, true},
		{"text mode", "<", `XML_SET(USER_XML,"/root",USER_TEXT,0,1)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_N\n#DIMS USER_XML\n#DIMS USER_TEXT\nUSER_XML '= \"<root/>\"\nUSER_TEXT '= \"" + test.value + "\"\nUSER_N=" + test.call + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", Encoding: "utf-8", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 7); got != test.want {
				t.Fatalf("ERA178=%t, want %t: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestXMLLiteralRuntimeControlsRemainClean(t *testing.T) {
	tests := []string{
		`USER_N = XML_GET("<root/>", "/root")`,
		`USER_N = XML_REPLACE("missing", "<node/>")`,
		`USER_N = XML_ADDNODE_BYNAME("missing", "/root", "[")`,
		`USER_N = XML_GET("<root/>", "/root", 1)`,
		`USER_N = XML_GET("<root/>", "/root", )`,
	}
	for _, call := range tests {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n" + call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA178", 3) {
				t.Fatalf("control produced ERA178: %+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLKnownMalformedInputsDoNotDuplicateXPathDiagnostics(t *testing.T) {
	tests := []string{
		`USER_N = XML_REPLACE("<root/>", "[", "[")`,
		`USER_N = XML_REPLACE("<", "[", "<node/>")`,
	}
	for _, call := range tests {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n" + call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if strings.Contains(diagnostic.Message, "invalid XPath") {
					t.Fatalf("unreachable XPath diagnostic: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestXMLXPathChecksRequireResourcePresence(t *testing.T) {
	for _, test := range []struct {
		name, call string
	}{
		{name: "get", call: `XML_GET(1, "[")`},
		{name: "set", call: `XML_SET(1, "[", "x")`},
		{name: "remove", call: `XML_REMOVENODE(1, "[")`},
		{name: "replace", call: `XML_REPLACE(1, "[", "<x/>")`},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, present := range []bool{false, true} {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n"
				if present {
					source += `USER_N = XML_DOCUMENT(1, "<root/>")` + "\n"
				}
				line := 3
				if present {
					line++
				}
				source += "USER_N = " + test.call + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA178", line); got != present {
					t.Fatalf("present=%t: ERA178=%t, diagnostics=%+v", present, got, result.Diagnostics)
				}
			}
		})
	}
}
