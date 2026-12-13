package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLMutationFirstFailure(t *testing.T) {
	for _, test := range []struct {
		name, document, command string
		firstCode               string
		tail                    bool
	}{
		{"multiple invalid attribute", "<r><x/><x/></r>", `XML_ADDATTRIBUTE USER_XML,"/r/x","a b","v"`, "ERA178", false},
		{"multiple valid attribute", "<r><x/><x/></r>", `XML_ADDATTRIBUTE USER_XML,"/r/x","a","v"`, "", true},
		{"multiple invalid node", "<r><x/><x/></r>", `XML_ADDNODE USER_XML,"/r/x","<"`, "ERA178", false},
		{"node payload divisor", "<r/>", `XML_ADDNODE USER_XML,"/r",TOSTR(1/USER_Z)`, "ERA146", false},
		{"unselected node payload", "<r/>", `XML_ADDNODE USER_XML,"/none",TOSTR(1/USER_Z)`, "", true},
		{"node setall divisor", "<r/>", `XML_ADDNODE USER_XML,"/r","<x/>",0,1/USER_Z`, "ERA146", false},
		{"unselected setall", "<r/>", `XML_ADDNODE USER_XML,"/none","<x/>",0,1/USER_Z`, "", true},
		{"set reads value with no match", "<r/>", `XML_SET USER_XML,"/none",TOSTR(1/USER_Z)`, "ERA146", false},
		{"set value on element", "<r>text</r>", `XML_SET USER_XML,"/r","value"`, "ERA178", false},
		{"set inner text on element", "<r>text</r>", `XML_SET USER_XML,"/r","value",0,1`, "", true},
		{"set value on text", "<r>text</r>", `XML_SET USER_XML,"/r/text()","value"`, "", true},
		{"set inner xml on text", "<r>text</r>", `XML_SET USER_XML,"/r/text()","value",0,2`, "ERA178", false},
		{"append node to attribute", "<r a='v'/>", `XML_ADDNODE USER_XML,"/r/@a","<x/>"`, "ERA178", false},
		{"append attribute to attribute", "<r a='v'/>", `XML_ADDATTRIBUTE USER_XML,"/r/@a","new","value"`, "ERA178", false},
		{"set inner xml on attribute", "<r a='v'/>", `XML_SET USER_XML,"/r/@a","<x/>",0,2`, "ERA178", false},
		{"set value on attribute", "<r a='v'/>", `XML_SET USER_XML,"/r/@a","value"`, "", true},
		{"set inner text on document", "<r/>", `XML_SET USER_XML,"/","value",0,1`, "ERA178", false},
		{"invalid reference", "<r/>", `XML_ADDNODE "<r/>","/","<x/>"`, "ERA178", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIMS USER_XML\n#DIM USER_Z\nUSER_XML '= %q\nUSER_Z=0\nSKIPDISP 0\n%s\nPRINTV 1/USER_Z\nRETURN\n", test.document, test.command)
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			var statement []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 7 && (diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178") {
					statement = append(statement, diagnostic.Code)
				}
			}
			if test.firstCode == "" && len(statement) != 0 || test.firstCode != "" && (len(statement) != 1 || statement[0] != test.firstCode) || hasDiagnostic(result, "ERA146", 8) != test.tail {
				t.Fatalf("statement=%v tail=%v diagnostics=%+v", statement, test.tail, result.Diagnostics)
			}
		})
	}
}

func TestXMLStoredDocumentContentChanges(t *testing.T) {
	for _, test := range []struct {
		name, change, path string
		want, tail         bool
	}{
		{"original selected", "", "/r/old", true, false},
		{"original absent", "", "/r/new", false, true},
		{"replaced old", `XML_SET_BYNAME "d","/r","<new/>",0,2` + "\n", "/r/old", false, true},
		{"replaced new", `XML_SET_BYNAME "d","/r","<new/>",0,2` + "\n", "/r/new", true, false},
		{"appended new", `XML_ADDNODE_BYNAME "d","/r","<new/>"` + "\n", "/r/new", true, false},
		{"unrelated release", `XML_RELEASE "other"` + "\n", "/r/old", true, false},
		{"same key released", `XML_RELEASE "d"` + "\n", "/r/old", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" +
				`XML_RELEASE "d"` + "\n" + `XML_DOCUMENT "d","<r><old/></r>"` + "\n" +
				test.change + fmt.Sprintf(`XML_ADDATTRIBUTE_BYNAME "d",%q,"a b","v"`, test.path) + "\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178"
			}
			tail := false
			for _, diagnostic := range result.Diagnostics {
				tail = tail || diagnostic.Code == "ERA146"
			}
			if found != test.want || tail != test.tail {
				t.Fatalf("attribute=%v tail=%v diagnostics=%+v", found, tail, result.Diagnostics)
			}
		})
	}
}
