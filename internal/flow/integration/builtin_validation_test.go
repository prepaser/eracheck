package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestUnsupportedXMLLiteralDoesNotProveLaterArgumentsEvaluated(t *testing.T) {
	for _, test := range []struct {
		name, document string
		wantDivision   bool
	}{
		{name: "plain valid", document: "<root/>", wantDivision: true},
		{name: "malformed doctype", document: "<!DOCTYPE 1root><root/>"},
		{name: "unsupported doctype", document: "<!DOCTYPE root><root/>"},
		{name: "malformed comment", document: "<root><!--a---></root>"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_ZERO\n#DIMS USER_XML\nUSER_ZERO = 0\nUSER_XML '= %q\nUSER_N = XML_SET(USER_XML, \"/root\", TOSTR(1 / USER_ZERO))\nRETURN\n", test.document)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 7); got != test.wantDivision {
				t.Fatalf("ERA146=%t want=%t: %+v", got, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestXMLSetValidatesXPathForKnownStringVariable(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(`@MAIN
#DIMS USER_S
#DIM USER_N
USER_S '= "<d/>"
USER_N = XML_SET(USER_S, "/[", "x")
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA178")
	found := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && (diagnostic.Line != 5 || !strings.Contains(diagnostic.Message, "invalid XPath")) {
			t.Fatalf("unrelated XML argument failure: %+v", result.Diagnostics)
		}
		found = found || diagnostic.Code == "ERA178" && diagnostic.Line == 5 && strings.Contains(diagnostic.Message, "invalid XPath")
	}
	if !found {
		t.Fatalf("known string XML was treated as a resource ID: %+v", result.Diagnostics)
	}
}

func TestXMLGetLiteralXPathValidationDoesNotRequireFlow(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#DIM USER_N\nUSER_N = XML_GET(\"<d/>\", \"/[\")\nRETURN\n"), 0o600)
	for _, level := range []string{"light", "medium", "full"} {
		result, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em", AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result, "ERA178")
		found := false
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA178" && (diagnostic.Line != 3 || !strings.Contains(diagnostic.Message, "invalid XPath")) {
				t.Fatalf("unrelated XML argument failure: %+v", result.Diagnostics)
			}
			found = found || diagnostic.Code == "ERA178" && diagnostic.Line == 3 && strings.Contains(diagnostic.Message, "invalid XPath")
		}
		if !found {
			t.Fatalf("%s discarded literal XPath validation: %+v", level, result.Diagnostics)
		}
	}
}
