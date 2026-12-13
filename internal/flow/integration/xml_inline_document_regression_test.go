package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTrackedInlineXMLDocumentFailurePrecedesXPath(t *testing.T) {
	for _, name := range []string{"XML_GET", "XML_SET", "XML_ADDNODE", "XML_REMOVENODE", "XML_ADDATTRIBUTE", "XML_REMOVEATTRIBUTE", "XML_REPLACE"} {
		for _, expression := range []bool{false, true} {
			for _, document := range []string{"<", "<r/>"} {
				t.Run(fmt.Sprintf("%s/expression=%t/document=%q", name, expression, document), func(t *testing.T) {
					args := `USER_XML,"["`
					if name == "XML_SET" {
						args += `,"value"`
					} else if name == "XML_ADDNODE" {
						args += `,"<x/>"`
					} else if name == "XML_ADDATTRIBUTE" {
						args += `,"name","value"`
					} else if name == "XML_REPLACE" {
						args += `,"<x/>"`
					}
					call := name + " " + args
					if expression {
						call = "USER_N=" + name + "(" + args + ")"
					}
					source := "@MAIN\n#DIM USER_N\n#DIMS USER_XML\nUSER_XML '= \"" + document + "\"\n" + call + "\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
					var documentError, pathError bool
					for _, diagnostic := range result.Diagnostics {
						documentError = documentError || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "invalid XML document")
						pathError = pathError || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "invalid XPath")
					}
					wantPath := document != "<"
					if documentError != (document == "<") || pathError != wantPath {
						t.Fatalf("document error=%t, path error=%t: %+v", documentError, pathError, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTrackedInlineXMLAddNodeReadsPayloadAfterRootSelection(t *testing.T) {
	for _, test := range []struct {
		name, path, options string
		want                bool
	}{
		{"selected", "/r", "", true},
		{"selected optional arguments", "/r", ",0,0", true},
		{"missing", "/none", "", false},
		{"missing optional arguments", "/none", ",0,0", false},
		{"selected nested", "/r/x", "", true},
		{"selected descendant", "//x", "", true},
	} {
		for _, expression := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expression=%t", test.name, expression), func(t *testing.T) {
				args := `USER_XML,"` + test.path + `","<x>"+TOSTR(1/USER_Z)+"</x>"` + test.options
				call := "XML_ADDNODE " + args
				if expression {
					call = "USER_N=XML_ADDNODE(" + args + ")"
				}
				source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIMS USER_XML\nUSER_Z=0\nUSER_XML '= \"<r><x/></r>\"\n" + call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA146", 7); got != test.want {
					t.Fatalf("division = %t, want %t: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestXMLAddEagerMethodArgument(t *testing.T) {
	for _, name := range []string{"XML_ADDNODE", "XML_ADDATTRIBUTE"} {
		args := `USER_XML,"/none","<x/>"`
		if name == "XML_ADDATTRIBUTE" {
			args += `,"value"`
		}
		args += `,1/USER_Z`
		source := "@MAIN\n#DIM USER_Z\n#DIMS USER_XML\nUSER_Z=0\nUSER_XML '= \"<r/>\"\n" + name + " " + args + "\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
		if !hasDiagnostic(result, "ERA146", 6) {
			t.Fatalf("%s: missing division diagnostic: %+v", name, result.Diagnostics)
		}
	}
}

func TestTrackedXMLDocumentPayloadAndMutation(t *testing.T) {
	for _, test := range []struct {
		name, setup, call string
		want              bool
	}{
		{"document absent", `XML_RELEASE "d"`, `XML_DOCUMENT "d",USER_DOC`, true},
		{"document present", `XML_DOCUMENT "d","<r/>"`, `XML_DOCUMENT "d",USER_DOC`, false},
		{"set inner xml", "", `XML_SET USER_XML,"/r","<",0,2`, true},
		{"set text", "", `XML_SET USER_XML,"/r","<",0,1`, false},
		{"set absent node", "", `XML_SET USER_XML,"/none","<",0,2`, false},
		{"set inner xml nested", "USER_XML '= \"<r><x/></r>\"", `XML_SET USER_XML,"/r/x","<",0,2`, true},
		{"set inner xml multiple", "USER_XML '= \"<r><x/><x/></r>\"", `XML_SET USER_XML,"/r/x","<",0,2`, false},
		{"set inner xml multiple all", "USER_XML '= \"<r><x/><x/></r>\"", `XML_SET USER_XML,"/r/x","<",1,2`, true},
		{"attribute invalid", "", `XML_ADDATTRIBUTE USER_XML,"/r","a:b:c","v"`, true},
		{"attribute valid", "", `XML_ADDATTRIBUTE USER_XML,"/r","1abc","v"`, false},
		{"attribute absent node", "", `XML_ADDATTRIBUTE USER_XML,"/none","a:b:c","v"`, false},
		{"add node invalid", "", `XML_ADDNODE USER_XML,"/r","<"`, true},
		{"add node missing", "", `XML_ADDNODE USER_XML,"/none","<"`, false},
		{"add node method fails first", "#DIM USER_Z\nUSER_Z=0", `XML_ADDNODE USER_XML,"/r","<",1/USER_Z`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIMS USER_DOC\n#DIMS USER_XML\nUSER_DOC '= \"<\"\nUSER_XML '= \"<r/>\"\n" + test.setup + "\n" + test.call + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && (strings.Contains(diagnostic.Message, "invalid XML document") || strings.Contains(diagnostic.Message, "invalid XML content") || strings.Contains(diagnostic.Message, "invalid XML attribute"))
			}
			if found != test.want {
				t.Fatalf("diagnostic = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestXMLSetMultipleNodesWithSetAllRange(t *testing.T) {
	for _, test := range []struct {
		name            string
		initial, branch int
		path            string
		want            bool
	}{
		{"negative through zero", -1, 0, "/r/x", false},
		{"zero through positive", 0, 1, "/r/x", false},
		{"negative", -2, -1, "/r/x", true},
		{"positive", 1, 2, "/r/x", true},
		{"single node", -1, 0, "/r/x[1]", true},
	} {
		for _, expression := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expression=%t", test.name, expression), func(t *testing.T) {
				args := `USER_XML,"` + test.path + `","<",USER_ALL,2`
				call := "XML_SET " + args
				if expression {
					call = "USER_N=XML_SET(" + args + ")"
				}
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_ALL\n#DIMS USER_XML\nUSER_ALL=%d\nIF ARG\nUSER_ALL=%d\nENDIF\nUSER_XML '= \"<r><x/><x/></r>\"\n%s\nRETURN\n", test.initial, test.branch, call)
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "invalid XML content")
				}
				if found != test.want {
					t.Fatalf("invalid XML content = %t, want %t: %+v", found, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestXMLSelectedNodeEvaluatesDeferredOperands(t *testing.T) {
	for _, test := range []struct{ name, args string }{
		{"XML_ADDATTRIBUTE", `USER_XML,"%s","a",TOSTR(1/USER_Z)`},
		{"XML_REMOVENODE", `USER_XML,"%s",1/USER_Z`},
		{"XML_REMOVEATTRIBUTE", `USER_XML,"%s",1/USER_Z`},
		{"XML_REPLACE", `USER_XML,"%s","<y/>",1/USER_Z`},
	} {
		for _, path := range []string{"/r/x", "/r/y"} {
			for _, expression := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/expression=%t", test.name, path, expression), func(t *testing.T) {
					args := fmt.Sprintf(test.args, path)
					call := test.name + " " + args
					if expression {
						call = "USER_N=" + test.name + "(" + args + ")"
					}
					source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIMS USER_XML\nUSER_Z=0\nUSER_XML '= \"<r><x/></r>\"\n" + call + "\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
					if got := hasDiagnostic(result, "ERA146", 7); got != (path == "/r/x") {
						t.Fatalf("division = %t: %+v", got, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestXMLMutationFailureOrder(t *testing.T) {
	for _, test := range []struct {
		name, call        string
		division, invalid bool
	}{
		{"attribute before value", `XML_ADDATTRIBUTE USER_XML,"/r","a:b:c",TOSTR(1/USER_Z)`, false, true},
		{"set all before attribute", `XML_ADDATTRIBUTE USER_XML,"/r","a:b:c","v",0,1/USER_Z`, true, false},
		{"set all before node payload", `XML_ADDNODE USER_XML,"/r","<",0,1/USER_Z`, true, false},
		{"method before document", `XML_ADDNODE USER_BAD,"/r","<x/>",1/USER_Z`, true, false},
	} {
		for _, expression := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expression=%t", test.name, expression), func(t *testing.T) {
				call := test.call
				if expression {
					name, args, _ := strings.Cut(call, " ")
					call = "USER_N=" + name + "(" + args + ")"
				}
				source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIMS USER_XML\n#DIMS USER_BAD\nUSER_Z=0\nUSER_XML '= \"<r/>\"\nUSER_BAD '= \"<\"\n" + call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				var division, invalid bool
				for _, diagnostic := range result.Diagnostics {
					division = division || diagnostic.Code == "ERA146"
					invalid = invalid || diagnostic.Code == "ERA178" && (strings.Contains(diagnostic.Message, "invalid XML document") || strings.Contains(diagnostic.Message, "invalid XML attribute"))
				}
				if division != test.division || invalid != test.invalid {
					t.Fatalf("division=%t invalid=%t: %+v", division, invalid, result.Diagnostics)
				}
			})
		}
	}
}

func TestXMLAttributeNameBeforeValueMutation(t *testing.T) {
	for _, expression := range []bool{false, true} {
		for _, test := range []struct {
			name, path, value string
			want              bool
		}{
			{"", "/r", "TOSTR(++USER_X)", true},
			{"", "/r", `TOSTR(VARSETEX("USER_X",1))`, true},
			{"", "/r", "TOSTR(1/0)", false},
			{"valid", "/r", "TOSTR(++USER_X)", false},
			{"", "/none", "TOSTR(++USER_X)", false},
		} {
			t.Run(fmt.Sprintf("%q/%s/%s/expression=%t", test.name, test.path, test.value, expression), func(t *testing.T) {
				args := `USER_XML,"` + test.path + `","` + test.name + `",` + test.value
				call := "XML_ADDATTRIBUTE " + args
				if expression {
					call = "USER_N=XML_ADDATTRIBUTE(" + args + ")"
				}
				source := "@MAIN\n#DIM USER_N\n#DIM USER_X\n#DIMS USER_XML\nUSER_XML '= \"<r/>\"\n" + call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "invalid XML attribute")
				}
				if found != test.want {
					t.Fatalf("invalid attribute = %t, want %t: %+v", found, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestResourceArgumentsInDuplicateEventHandlers(t *testing.T) {
	for _, call := range []string{`XML_DOCUMENT "x","<r>"+TOSTR(1/USER_Z)+"</r>"`, `MAP_HAS "m",TOSTR(1/USER_Z)`} {
		for _, other := range []string{"", "@EVENTCOMEND\nRETURN\n", "@EVENTCOMEND\n#DIM USER_Z\nUSER_Z=1\nPRINTV 1/USER_Z\nRETURN\n"} {
			t.Run(fmt.Sprintf("%s/other=%q", call, other), func(t *testing.T) {
				source := "@EVENTCOMEND\n#DIM USER_Z\nUSER_Z=0\nMAP_RELEASE \"m\"\nMAP_CREATE \"m\"\n" + call + "\nRETURN\n" + other
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, "ERA146", 6) {
					t.Fatalf("missing division diagnostic: %+v", result.Diagnostics)
				}
				if hasDiagnostic(result, "ERA146", 11) {
					t.Fatalf("other event inherited the wrong local value: %+v", result.Diagnostics)
				}
			})
		}
	}
}
