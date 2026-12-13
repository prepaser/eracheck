package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeChecksRespectProvenNestedCallExecution(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_N
USER_N = 0
USER_N = USER_N && XML_REPLACE("missing", "[")
USER_N = 1
USER_N = USER_N && XML_REPLACE("missing", "[")
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	for _, level := range []string{"medium", "heavy", "full"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
				t.Fatalf("%s reported a skipped nested call: %+v", level, result.Diagnostics)
			}
		}
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA178" && diagnostic.Line == 6 && strings.Contains(diagnostic.Message, "invalid XML document")
		}
		if !found {
			t.Fatalf("%s suppressed an executed nested call: %+v", level, result.Diagnostics)
		}
	}
}

func TestRuntimeChecksRespectConditionalBuiltinArguments(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_RESULT
GCREATE 0, 10, 10
USER_RESULT = ALLSAMES(0, 1, GSETFONT(0, "Arial"))
USER_RESULT = ALLSAMES(0, 0, GSETFONT(0, "Arial"))
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
			t.Fatalf("reported a skipped ALLSAMES argument: %+v", result.Diagnostics)
		}
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		found = found || diagnostic.Code == "ERA178" && diagnostic.Line == 5
	}
	if !found {
		t.Fatalf("suppressed an evaluated ALLSAMES argument: %+v", result.Diagnostics)
	}
}

func TestRuntimeChecksRespectResourceGuardedBuiltinArguments(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_RESULT
GCREATE 0, 10, 10
USER_RESULT = DT_CELL_GET("missing", 0, "id", GSETFONT(0, "Arial"))
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
			t.Fatalf("reported an argument skipped for a missing DataTable: %+v", result.Diagnostics)
		}
	}
}

func TestRuntimeChecksRespectGraphicsResourceGuard(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_RESULT
GDISPOSE 0
USER_RESULT = GSETFONT(0, TOSTR(XML_GET("<root/>", "[")), 1)
GCREATE 0, 10, 10
USER_RESULT = GSETFONT(0, TOSTR(XML_GET("<root/>", "[")), 1)
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA178", 4) {
		t.Fatalf("reported nested call after absent graphics early return: %+v", result.Diagnostics)
	}
	if !hasDiagnostic(result, "ERA178", 6) {
		t.Fatalf("present graphics lost nested runtime check: %+v", result.Diagnostics)
	}
}

func TestRuntimeChecksRespectEmptyXMLSelection(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_RESULT
#DIMS USER_XML
USER_XML '= "<root/>"
USER_RESULT = XML_ADDNODE(USER_XML, "/missing", TOSTR(XML_GET("<root/>", "[")))
USER_RESULT = XML_ADDNODE(USER_XML, "/root", TOSTR(XML_GET("<root/>", "[")))
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	for _, level := range []string{"medium", "heavy", "full"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA178", 5) {
			t.Fatalf("%s reported payload for empty XPath selection: %+v", level, result.Diagnostics)
		}
		if !hasDiagnostic(result, "ERA178", 6) {
			t.Fatalf("%s lost payload check for selected root: %+v", level, result.Diagnostics)
		}
	}
}

func TestRuntimeChecksKeepUnknownConditionalBranchesIndependent(t *testing.T) {
	root := t.TempDir()
	source := `@CHECK(USER_CONDITION)
#DIM USER_RESULT
DT_RELEASE "db"
USER_RESULT = USER_CONDITION ? DT_CREATE("db") # DT_CELL_GET("db", 0, "id", XML_GET("<root/>", "["))
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA178", 4) {
		t.Fatalf("one conditional branch changed the other's resource state: %+v", result.Diagnostics)
	}
}
