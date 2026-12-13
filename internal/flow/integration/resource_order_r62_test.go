package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableOptionsConstructionOrder(t *testing.T) {
	for _, test := range []struct {
		name, reduction, statement string
		want                       string
	}{
		{"invalid keyword", "NO", `DT_COLUMN_OPTIONS "d","id",BAD,1/0`, "ERA156"},
		{"invalid keyword while reducing", "YES", `DT_COLUMN_OPTIONS "d","id",BAD,1/0`, "ERA156"},
		{"earlier reduction", "YES", `DT_COLUMN_OPTIONS TOSTR(1/0),"id",BAD,1`, "ERA146"},
		{"earlier value is deferred", "NO", `DT_COLUMN_OPTIONS TOSTR(1/USER_Z),"id",BAD,1`, "ERA156"},
		{"numeric name", "NO", `DT_COLUMN_OPTIONS "d",1/USER_Z,DEFAULT,1`, ""},
		{"string name", "NO", `DT_COLUMN_OPTIONS "d",TOSTR(1/USER_Z),DEFAULT,1`, "ERA146"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+test.reduction+"\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_Z\nUSER_Z=0\n"+test.statement+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, code := range []string{"ERA146", "ERA156"} {
				if hasDiagnostic(result, code, 4) != (code == test.want) {
					t.Fatalf("%s: %+v", code, result.Diagnostics)
				}
			}
		})
	}
}

func TestXMLStoredMutationAndInsertionFailures(t *testing.T) {
	for _, test := range []struct {
		name, setup, call, message string
		want, tail                 bool
	}{
		{"stored attribute", `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r/>"`, `XML_ADDATTRIBUTE_BYNAME "d","/r","a b","v"`, "attribute name", true, false},
		{"stored invalid payload", `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r/>"`, `XML_ADDNODE_BYNAME "d","/r","<"`, "invalid XML", true, false},
		{"stored invalid set", `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r/>"`, `XML_SET_BYNAME "d","/r","<",0,2`, "invalid XML", true, false},
		{"stored missing", `XML_RELEASE "d"` + "\n" + `XML_RELEASE "d"`, `XML_ADDATTRIBUTE_BYNAME "d","/r","a b","v"`, "attribute name", false, true},
		{"stored absent node", `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r/>"`, `XML_ADDATTRIBUTE_BYNAME "d","/none","a b","v"`, "attribute name", false, true},
		{"document insertion", `USER_XML '= "<r/>"` + "\n" + `USER_Z=0`, `XML_ADDNODE USER_XML,"/","<x/>"`, "cannot insert", true, false},
		{"method int32 wrap", `USER_XML '= "<r/>"` + "\n" + `USER_Z=0`, `XML_ADDNODE USER_XML,"/","<x/>",4294967296`, "cannot insert", true, false},
		{"method int32 valid", `USER_XML '= "<r/>"` + "\n" + `USER_Z=0`, `XML_ADDNODE USER_XML,"/","<x/>",4294967297`, "cannot insert", false, true},
		{"element insertion", `USER_XML '= "<r/>"` + "\n" + `USER_Z=0`, `XML_ADDNODE USER_XML,"/r","<x/>"`, "cannot insert", false, true},
		{"text insertion", `USER_XML '= "<r>text</r>"` + "\n" + `USER_Z=0`, `XML_ADDATTRIBUTE USER_XML,"/r/text()","a","v"`, "cannot insert", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_XML\n" + test.setup + "\n" + test.call + "\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, test.message)
			}
			if found != test.want || hasDiagnostic(result, "ERA146", 9) != test.tail {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLStoredDocumentProofStopsAtMutation(t *testing.T) {
	for _, test := range []struct {
		name, middle string
		want         bool
	}{
		{"unmodified", "", true},
		{"released", `XML_RELEASE "d"` + "\n", false},
		{"replaced", `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<other/>"` + "\n", false},
		{"possible release", "IF RAND:2\n" + `XML_RELEASE "d"` + "\nENDIF\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n" + `XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r/>"` + "\n" + test.middle + `XML_ADDATTRIBUTE_BYNAME "d","/r","a b","v"` + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "attribute name")
			}
			if found != test.want {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLMutationRejectedTypes(t *testing.T) {
	for _, call := range []string{
		`XML_ADDATTRIBUTE "<r/>","/r","a",1`,
		`XML_ADDNODE "<r/>","/r","<x/>","bad"`,
		`XML_SET "<r/>","/r","x","bad",2`,
	} {
		t.Run(call, func(t *testing.T) {
			result := analyzeSource(t, "@MAIN\n"+call+"\nRETURN\n", model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "wrong value type")
			}
			if !found {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestDataTableTrackedKeyAcrossStatements(t *testing.T) {
	for _, test := range []struct {
		name, middle string
		want         bool
	}{
		{"unrelated assignment", "USER_Z=1\n", true},
		{"unrelated print", "PRINTL text\n", true},
		{"unrelated call", "CALL USER_OK\n", true},
		{"conditional preserved", "IF USER_Z\nPRINTL text\nENDIF\n", true},
		{"conditional key write", "IF RAND:2\nUSER_T '= \"other\"\nENDIF\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_T\nUSER_Z=0\nUSER_T '= \"d\"\n" + test.middle +
				"DT_RELEASE USER_T\nDT_CREATE USER_T\nDT_COLUMN_OPTIONS \"d\",\"id\",DEFAULT,\"x\"\nRETURN\n@USER_OK\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "wrong type")
			}
			if found != test.want {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}
