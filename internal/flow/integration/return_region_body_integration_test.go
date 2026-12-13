package integration

import (
	"testing"
)

func TestReturnRegionPairedBranchLateRisk(t *testing.T) {
	source := `@MAIN
#DIM ITEM_VALUES,3
#DIM USER_COUNT
FOR LOCAL,1,5
IF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)
USER_COUNT = 1
ELSE
USER_COUNT = 2
ENDIF
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 3
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`
	result, _ := analyzeAllAudits(t, source)
	assertNoUnexpectedErrors(t, result, "ERA164")
	if got := countDiagnostics(result.Diagnostics, "ERA164"); got != 1 {
		t.Fatalf("paired late risk produced ERA164=%d: %+v", got, result.Diagnostics)
	}
}

func TestReturnRegionPartialBranchAndDynamicCallStayUnknown(t *testing.T) {
	sources := []string{
		`@MAIN
#DIM ITEM_VALUES,4
#DIM USER_COUNT
FOR LOCAL,1,5
IF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)
USER_COUNT = 1
ELSE
BREAK
ENDIF
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 3
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`,
		`@MAIN
#DIM ITEM_VALUES,4
#DIM USER_COUNT
FOR LOCAL,1,5
IF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)
USER_COUNT = UNKNOWN()
ELSE
USER_COUNT = 2
ENDIF
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 3
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
@UNKNOWN
#FUNCTION
RETURNF RAND:2
`,
	}
	for _, source := range sources {
		result, _ := analyzeAllAudits(t, source)
		assertNoUnexpectedErrors(t, result)
		if got := countDiagnostics(result.Diagnostics, "ERA164"); got != 0 {
			t.Fatalf("partial/dynamic branch produced ERA164=%d: %+v", got, result.Diagnostics)
		}
	}
}
