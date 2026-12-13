package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLMutationFirstFailureStopsContinuation(t *testing.T) {
	for _, test := range []struct {
		name, call, code string
		fault            bool
	}{
		{"early operand", `XML_ADDNODE USER_XML,"/r","<x/>",1/USER_Z`, "ERA146", true},
		{"invalid content", `XML_ADDATTRIBUTE USER_XML,"/r","a:b:c","v"`, "ERA178", true},
		{"valid attribute", `XML_ADDATTRIBUTE USER_XML,"/r","id","v"`, "ERA146", false},
	} {
		for _, expression := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expression=%t", test.name, expression), func(t *testing.T) {
				call := test.call
				if expression {
					for i, r := range call {
						if r == ' ' {
							call = "USER_R=" + call[:i] + "(" + call[i+1:] + ")"
							break
						}
					}
				}
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_R\n#DIMS USER_XML\nSKIPDISP 0\nUSER_Z=0\nUSER_XML '= \"<r/>\"\n" + call + "\nPRINTV 1/USER_Z\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, test.code, 8) != test.fault || hasDiagnostic(result, "ERA146", 9) == test.fault {
					t.Fatalf("unexpected first failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}
