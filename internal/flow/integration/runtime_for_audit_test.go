package integration

import (
	"strings"
	"testing"
)

func TestForLineageUsesSavenosMethodContract(t *testing.T) {
	result, audit := analyzeAllAudits(t, "@MAIN\n#DIM LCOUNT\nFOR LCOUNT, 0, 20\nSIF LCOUNT >= SAVENOS()\nBREAK\nNEXT\n")
	if !summaryHasProvenFalseCondition(result, 4) {
		t.Fatal("FOR lineage lost the independent SAVENOS method bound")
	}
	for _, item := range audit.LineageSuppressions {
		if item.Line == 4 {
			t.Fatalf("structured FOR lineage was not resolved: %+v", item)
		}
	}
	invalid, _ := analyzeAllAudits(t, "@MAIN\n#DIM LCOUNT\nFOR LCOUNT, 0, 20\nSIF LCOUNT >= SAVENOS(1)\nBREAK\nNEXT\n")
	if era200Lines(invalid)[4] {
		t.Fatal("command arity was accepted for the SAVENOS method")
	}
}
func TestForGuardAfterConditionalArrayWrites(t *testing.T) {
	for _, test := range []struct {
		end, condition string
		want           bool
	}{
		{"30", "USER_I > 29", true},
		{"30", "USER_I >= 29", false},
		{"ARG:1", "USER_I > 29", false},
	} {
		source := "@MAIN(ARG:0,ARG:1)\n#DIM USER_I\n#DIM TABLE, 30\nFOR USER_I, 0, " + test.end + "\nSIF TABLE:USER_I > 0\nCONTINUE\nIF ARG == 1\nTABLE:USER_I = 1\nSIF " + test.condition + "\nBREAK\nELSEIF ARG == 0\nTABLE:USER_I = 2\nENDIF\nNEXT\n"
		result, _ := analyzeAllAudits(t, source)
		assertNoUnexpectedErrors(t, result)
		if got := summaryHasProvenFalseCondition(result, 9); got != test.want {
			t.Fatalf("end=%s condition=%s: proven=%v want=%v: %+v", test.end, test.condition, got, test.want, result.Diagnostics)
		}
	}
}
func TestForLineagePreservesUnaryRemainderPrecedence(t *testing.T) {
	for _, test := range []struct {
		end, condition string
		want           bool
	}{
		{"881", "!(USER_I-699)%3", true},
		{"881", "!((USER_I-699)%3)", false},
		{"ARG", "!(USER_I-699)%3", false},
	} {
		result, _ := analyzeAllAudits(t, "@MAIN(ARG)\n#DIM USER_I\nFOR USER_I, 700, "+test.end+"\nIF "+test.condition+"\nCONTINUE\nENDIF\nNEXT\n")
		assertNoUnexpectedErrors(t, result)
		if got := summaryHasProvenFalseCondition(result, 4); got != test.want {
			t.Fatalf("end=%s condition=%s: proven=%v want=%v: %+v", test.end, test.condition, got, test.want, result.Diagnostics)
		}
	}
}
func TestDynamicCounterLineageAuthenticatesEvent45Shape(t *testing.T) {
	source := `@MAIN
#DIM DYNAMIC L_I
#DIM DYNAMIC OTHER
FOR L_I, 2501, 3999
SIF L_I > 2100 && L_I < 2500
CONTINUE
SIF L_I > 2600 && L_I < 2698
CONTINUE
TRYCALLFORM SKILL_NAME_{L_I}
PRINTFORM [{L_I}] %RESULTS,26,LEFT%
SIF L_I < 0
CONTINUE
IF L_I > 2100 && L_I < 2500
PRINTL impossible
ENDIF
NEXT
TRYCALLFORM SKILL_{OTHER}
`
	result, audit := analyzeAllAudits(t, source)
	if !summaryHasProvenFalseCondition(result, 5) {
		t.Fatalf("EVENT_45-shaped counter range was not proven: %+v", result.Diagnostics)
	}
	for _, suppression := range audit.LineageSuppressions {
		if suppression.Line == 5 {
			t.Fatalf("counter condition remained suppressed: %+v", suppression)
		}
	}
}
func TestDynamicCounterLineageRejectsFullBodyUnsafeChanges(t *testing.T) {
	for _, test := range []struct {
		name, prefix, body string
		want               bool
	}{
		{name: "direct write", body: "L_I += 1"},
		{name: "ref escape", body: "CALL UNKNOWN(L_I)"},
		{name: "late write", body: "IF L_I > 2100 && L_I < 2500\nPRINTL impossible\nENDIF\nL_I = 0"},
		{name: "jump", body: "$INNER\nSIF L_I < 0\nGOTO INNER"},
		{name: "pre-loop write", prefix: "L_I = 0\n", want: true},
		{name: "pre-loop ref escape", prefix: "CALL UNKNOWN(L_I)\n"},
		{name: "pre-loop ref alias", prefix: "#DIM REF ALIAS\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := test.body
			if body == "" {
				body = "TRYCALLFORM SKILL_NAME_{L_I}"
			} else {
				body = "TRYCALLFORM SKILL_NAME_{L_I}\n" + body
			}
			source := "@MAIN\n#DIM DYNAMIC L_I\n" + test.prefix + "FOR L_I, 2501, 3999\nIF L_I > 2100 && L_I < 2500\nPRINTL maybe\nENDIF\n" + body + "\nNEXT\n"
			result, _ := analyzeAllAudits(t, source)
			position := strings.Index(source, "\nIF L_I > 2100")
			line := strings.Count(source[:position], "\n") + 2
			if got := summaryHasProvenFalseCondition(result, line); got != test.want {
				t.Fatalf("counter witness result=%v want=%v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
func TestDynamicCounterLineageKeepsShortCircuitArrayGuard(t *testing.T) {
	source := `@MAIN
#DIM DYNAMIC L_I
#DIM ITEM_LABEL
#DIM ITEM_VALUES, 10
ITEM_LABEL = 0
FOR L_I, 0, 20
IF ITEM_LABEL && ITEM_VALUES:L_I
PRINTL maybe
ENDIF
NEXT
`
	result, _ := analyzeAllAudits(t, source)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" {
			t.Fatalf("short-circuit array guard was treated as a whole-range proof: %+v", result.Diagnostics)
		}
	}
}
