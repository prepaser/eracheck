package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLDocumentEvaluatesPayloadRegardlessOfPriorExistence(t *testing.T) {
	for _, present := range []bool{false, true} {
		for _, expression := range []bool{false, true} {
			for _, divisor := range []int{0, 1} {
				t.Run(fmt.Sprintf("present=%t/expression=%t/divisor=%d", present, expression, divisor), func(t *testing.T) {
					prior := ""
					if present {
						prior = `XML_DOCUMENT "d","<r/>"` + "\n"
					}
					argument := `"<r>"+TOSTR(1/USER_Z)+"</r>"`
					call := `XML_DOCUMENT "d",` + argument
					if expression {
						call = `USER_N=XML_DOCUMENT("d",` + argument + `)`
					}
					source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=%d\nXML_RELEASE \"d\"\n%s%s\nRETURN\n", divisor, prior, call)
					result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
					if got := hasAnyDiagnostic(result, "ERA146"); got != (divisor == 0) {
						t.Fatalf("division = %t: %+v", got, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestXMLGetTrackedZeroOutputSelector(t *testing.T) {
	for _, test := range []struct {
		name, prior, argument string
		flag                  int
		expression, want      bool
	}{
		{"named zero command", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG`, 0, false, true},
		{"named zero expression", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG`, 0, true, true},
		{"named zero with style", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG,USER_Z`, 0, true, true},
		{"named one", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG`, 1, true, false},
		{"missing", "", `"d","/r",USER_FLAG`, 0, true, false},
		{"invalid path", `XML_DOCUMENT "d","<r/>"`, `"d","[",USER_FLAG`, 0, true, false},
		{"invalid style", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG,1/USER_Z`, 0, true, false},
		{"style changes selector", `XML_DOCUMENT "d","<r/>"`, `"d","/r",USER_FLAG,++USER_FLAG`, 0, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			prior := ""
			if test.prior != "" {
				prior = test.prior + "\n"
			}
			call := "XML_GET_BYNAME " + test.argument
			if test.expression {
				call = "USER_N=XML_GET_BYNAME(" + test.argument + ")"
			}
			source := fmt.Sprintf("@MAIN\n#DIM USER_FLAG\n#DIM USER_Z\n#DIM USER_N\nUSER_FLAG=%d\nUSER_Z=0\nXML_RELEASE \"d\"\n%s%s\nRETURN\n", test.flag, prior, call)
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" && diagnostic.Message == `argument 3 for built-in method "XML_GET_BYNAME" must be a nonzero output selector or a string array` {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("selector error = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestXMLGetInlineDocumentIsNotNamedResource(t *testing.T) {
	source := "@MAIN\n#DIMS USER_XML\n#DIM USER_FLAG\n#DIM USER_N\nUSER_XML '= \"<\"\nUSER_FLAG=0\nXML_DOCUMENT \"<\",\"<r/>\"\nUSER_N=XML_GET(USER_XML,\"/r\",USER_FLAG)\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Message == `argument 3 for built-in method "XML_GET" must be a nonzero output selector or a string array` {
			t.Fatalf("inline parse failure preceded output selector: %+v", result.Diagnostics)
		}
	}
}

func TestXMLGetTrackedZeroInlineAndNumericDocument(t *testing.T) {
	for _, test := range []struct {
		name, prior, call string
	}{
		{"inline", "", `USER_N=XML_GET("<r/>","/r",USER_FLAG)`},
		{"numeric", `XML_DOCUMENT 1,"<r/>"` + "\n", `USER_N=XML_GET(1,"/r",USER_FLAG)`},
		{"numeric byname", `XML_DOCUMENT 1,"<r/>"` + "\n", `USER_N=XML_GET_BYNAME(1,"/r",USER_FLAG)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_FLAG\n#DIM USER_N\nUSER_FLAG=0\n" + test.prior + test.call + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "must be a nonzero output selector") {
					found = true
				}
			}
			if !found {
				t.Fatalf("selector error missing: %+v", result.Diagnostics)
			}
		})
	}
}

func TestXMLGetTrackedZeroDoesNotReportAfterInitialBreak(t *testing.T) {
	source := "@MAIN\n#DIM USER_I\n#DIM USER_FLAG\nUSER_FLAG=0\nXML_RELEASE \"d\"\nXML_DOCUMENT \"d\",\"<r/>\"\nFOR USER_I,-2,5\nSIF USER_I<0\nBREAK\nXML_GET_BYNAME \"d\",\"/r\",USER_FLAG\nNEXT\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if hasDiagnostic(result, "ERA178", 10) {
		t.Fatalf("unreachable output selector diagnosed: %+v", result.Diagnostics)
	}
}
