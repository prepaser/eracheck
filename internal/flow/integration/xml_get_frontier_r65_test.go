package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLGetFirstFailure(t *testing.T) {
	for _, test := range []struct {
		name, document, path string
		fail                 bool
	}{
		{"document", "<r>", "/r", true},
		{"xpath", "<r/>", "/[", true},
		{"valid", "<r/>", "/r", false},
	} {
		for _, suffix := range []string{"", ",1", ",1,0", ",USER_OUT,1", ",RESULTS,1"} {
			for _, shape := range []string{"PRINTV %s", "USER_N=%s", "PRINTV 1+%s"} {
				t.Run(fmt.Sprintf("%s/%s/%s", test.name, suffix, shape), func(t *testing.T) {
					call := fmt.Sprintf(`XML_GET(USER_XML,USER_PATH%s)`, suffix)
					source := fmt.Sprintf("@MAIN\n#DIMS USER_XML\n#DIMS USER_PATH\n#DIMS USER_OUT,4\n#DIM USER_N\n#DIM USER_Z\nSKIPDISP 0\nUSER_XML '= %q\nUSER_PATH '= %q\nUSER_Z=0\n%s\nPRINTV 1/USER_Z\nRETURN\n", test.document, test.path, fmt.Sprintf(shape, call))
					result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
					if got := hasDiagnostic(result, "ERA178", 11); got != test.fail {
						t.Fatalf("XML diagnostic = %v, want %v: %+v", got, test.fail, result.Diagnostics)
					}
					if got := hasDiagnostic(result, "ERA146", 12); got == test.fail {
						t.Fatalf("tail diagnostic = %v, failure = %v: %+v", got, test.fail, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestXMLGetTrackedXPathEvaluationOrder(t *testing.T) {
	for _, test := range []struct {
		expression  string
		first, tail bool
	}{
		{`0&&XML_GET(USER_XML,USER_PATH,1)`, false, true},
		{`1||XML_GET(USER_XML,USER_PATH,1)`, false, true},
		{`1?1#XML_GET(USER_XML,USER_PATH,1)`, false, true},
		{`(1/USER_Z)+XML_GET(USER_XML,USER_PATH,1)`, false, false},
		{`XML_GET(USER_XML,USER_PATH,1)+(1/USER_Z)`, true, false},
		{`XML_GET(USER_XML,USER_PATH,1/USER_Z)`, true, false},
	} {
		t.Run(test.expression, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_XML\n#DIMS USER_PATH\nSKIPDISP 0\nUSER_Z=0\nUSER_XML '= \"<r/>\"\nUSER_PATH '= \"/[\"\nPRINTV " + test.expression + "\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 9); got != test.first {
				t.Fatalf("XPath diagnostic = %v, want %v: %+v", got, test.first, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA146", 10); got != test.tail {
				t.Fatalf("tail diagnostic = %v, want %v: %+v", got, test.tail, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetStoredDocumentXPath(t *testing.T) {
	for _, test := range []struct {
		name, key, call string
		present         bool
	}{
		{"string key", `"d"`, `XML_GET_BYNAME("d",USER_PATH,1)`, true},
		{"integer key by name", `"1"`, `XML_GET_BYNAME(1,USER_PATH,1)`, true},
		{"integer key", `"1"`, `XML_GET(1,USER_PATH,1)`, true},
		{"missing key", `"d"`, `XML_GET_BYNAME("missing",USER_PATH,1)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_PATH\nSKIPDISP 0\nUSER_Z=0\nUSER_PATH '= \"/[\"\nXML_RELEASE " + test.key + "\nXML_DOCUMENT " + test.key + ",\"<r/>\"\nPRINTV " + test.call + "\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 9); got != test.present {
				t.Fatalf("XPath diagnostic = %v, want %v: %+v", got, test.present, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA146", 10); got == test.present {
				t.Fatalf("tail diagnostic = %v, document present = %v: %+v", got, test.present, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetRejectsInvalidOutputReferenceAtConstruction(t *testing.T) {
	source := "@MAIN\n#DIMS USER_XML\n#DIMS USER_PATH\n#DIMS USER_OUTPUT,2,2\n#DIM USER_Z\nUSER_XML '= \"<r/>\"\nUSER_PATH '= \"/[\"\nUSER_Z=0\nPRINTV XML_GET(USER_XML,USER_PATH,USER_OUTPUT)\nPRINTV 1/USER_Z\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if !hasDiagnostic(result, "ERA178", 9) || hasDiagnostic(result, "ERA146", 10) {
		t.Fatalf("invalid output reference did not stop at construction: %+v", result.Diagnostics)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 9 && strings.Contains(diagnostic.Message, "XPath") {
			t.Fatalf("XPath was evaluated before construction failed: %+v", result.Diagnostics)
		}
	}
}

func TestXMLGetComputedDocumentFailure(t *testing.T) {
	for _, test := range []struct {
		name, suffix string
		failure      bool
	}{
		{"invalid", ">", true},
		{"valid", "/>", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_XML\nSKIPDISP 0\nUSER_Z=0\nUSER_XML '= \"<r\"\nPRINTV XML_GET(USER_XML+\"" + test.suffix + "\",\"/r\")\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 7); got != test.failure {
				t.Fatalf("document diagnostic = %v, want %v: %+v", got, test.failure, result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA146", 8); got == test.failure {
				t.Fatalf("tail diagnostic = %v, document failure = %v: %+v", got, test.failure, result.Diagnostics)
			}
		})
	}
}
