package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

const guardedItemSource = `@MAIN
#DIM ITEM_VALUES,60
#DIM ITEM_SIZES,60
#DIM ITEM_COUNT
#DIM MATCHED
#DIM TOTAL
#DIM MAXSIZE
FOR LOCAL,1,61
IF ITEM_LABEL(LOCAL) != ""
ITEM_COUNT++
SIF LOCAL < 10
PRINTFORM
IF ITEM_VALUES:(LOCAL)
MATCHED++
PRINTFORM [%ITEM_LABEL(LOCAL),18,LEFT%]
SETCOLOR 0xFFFFFF
SELECTCASE ITEM_VALUES:LOCAL
CASE 1 TO 3
PRINTFORM small
CASEELSE
PRINTFORM large
ENDSELECT
TOTAL += ITEM_VALUES:LOCAL
PRINTFORM {ITEM_VALUES:LOCAL}
SELECTCASE ITEM_SIZES:LOCAL
CASE 0 TO 10
PRINTFORM small
CASEELSE
PRINTFORM large
ENDSELECT
PRINTFORM {ITEM_SIZES:LOCAL}
SIF ITEM_SIZES:LOCAL > MAXSIZE
MAXSIZE = ITEM_SIZES:LOCAL
ELSE
PRINTFORM unknown
ENDIF
ENDIF
RESETCOLOR
NEXT
`

const guardedItemHelper = `@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 20,22 TO 32
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`

const guardedItemFormatter = `@CAPITALIZE(ARGS:0)
#FUNCTIONS
RETURNF TOUPPER(SUBSTRING(ARGS:0,0,1)) + SUBSTRING(ARGS:0,1,-1)
`

func TestGuardedItemComplexBodyCertifiesEachAccess(t *testing.T) {
	for _, formatter := range []string{"ITEM_LABEL(LOCAL)", "CAPITALIZE(ITEM_LABEL(LOCAL))"} {
		t.Run(formatter, func(t *testing.T) {
			source := strings.Replace(guardedItemSource, "%ITEM_LABEL(LOCAL),", "%"+formatter+",", 1)
			checkGuardedItemAccesses(t, source, guardedItemHelper+guardedItemFormatter, 8)
		})
	}
}

func checkGuardedItemAccesses(t *testing.T, source, helpers string, expected int) {
	t.Helper()
	result, audit := analyzeAuditedFiles(t, map[string][]byte{
		testMainFile: []byte(source),
		"names.erb":  []byte(helpers),
	})
	if countDiagnostics(result.Diagnostics, "ERA164") != 0 {
		t.Fatalf("guarded access warned: %+v", result.Diagnostics)
	}
	safe := 0
	for _, outcome := range audit.ProofOutcomes {
		if filepath.Base(outcome.File) != testMainFile || outcome.Code != "ERA164" {
			continue
		}
		if outcome.Submitted || outcome.Reason != "certified-access-in-bounds" {
			if expected == 0 {
				continue
			}
			t.Errorf("access remains unverified: %+v", outcome)
		} else {
			safe++
		}
	}
	if safe != expected {
		t.Fatalf("certified %d accesses, want %d", safe, expected)
	}
}

func TestGuardedItemRejectsUncertifiedFormattingHelpers(t *testing.T) {
	source := strings.Replace(guardedItemSource, "%ITEM_LABEL(LOCAL),", "%CAPITALIZE(ITEM_LABEL(LOCAL)),", 1)
	for _, helper := range []string{
		"@CAPITALIZE(ARGS:0)\n#FUNCTIONS\nRETURNF STRFORM(ARGS:0)\n",
		"@CAPITALIZE(RESULTS:0)\n#FUNCTIONS\nRETURNF RESULTS:0\n",
		"@CAPITALIZE(ARGS:0)\n#FUNCTIONS\nLOCAL@MAIN = 60\nRETURNF ARGS:0\n",
		"@CAPITALIZE(ARGS:0)\n#FUNCTIONS\nRETURNF OTHER(ARGS:0)\n@OTHER(ARGS:0)\n#FUNCTIONS\nRETURNF ARGS:0\n",
		guardedItemFormatter + guardedItemFormatter,
		guardedItemFormatter + "@TOUPPER(ARGS:0)\n#FUNCTIONS\nLOCAL@MAIN = 60\nRETURNF ARGS:0\n",
	} {
		checkGuardedItemAccesses(t, source, guardedItemHelper+helper, 0)
	}
	direct := strings.Replace(guardedItemSource, "ITEM_COUNT++", `PRINTS TOUPPER("x")`, 1)
	checkGuardedItemAccesses(t, direct, guardedItemHelper+"@TOUPPER(ARGS:0)\n#FUNCTIONS\nLOCAL@MAIN = 60\nRETURNF ARGS:0\n", 0)
}

func TestGuardedItemAcceptsPureFormattedTranslationFallback(t *testing.T) {
	source := strings.Replace(guardedItemSource, "%ITEM_LABEL(LOCAL),", "%CAPITALIZE(ITEM_LABEL_TR(LOCAL)),", 1)
	translation := `@ITEM_LABEL_TR(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 20,22 TO 32
RETURNF "item"
CASEELSE
RETURNF @"%ITEM_LABEL(ARG)%"
ENDSELECT
`
	checkGuardedItemAccesses(t, source, guardedItemHelper+guardedItemFormatter+translation, 8)
	checkGuardedItemAccesses(t, source, guardedItemHelper+guardedItemFormatter+strings.Replace(translation, "#FUNCTIONS", "#FUNCTION", 1), 0)
}

func TestMonotoneFlagLoopKeepsLaterCompactedIndexInBounds(t *testing.T) {
	const source = `@MAIN(ARG)
#FUNCTIONS
#DIMS ENTRY_IDS, 200
#DIMS NAMELIST, 200
#DIM SKIPPED
SKIPPED = 0
FOR LOCAL, 0, 200
IF !ARG || (ARG && ENTRY_IDS:LOCAL != ARG)
IF !SKIPPED
NAMELIST:LOCAL = ENTRY_IDS:LOCAL
ELSE
NAMELIST:(LOCAL-1) = ENTRY_IDS:LOCAL
ENDIF
ELSE
SKIPPED = 1
ENDIF
NEXT
RETURNF 0
`
	result, _ := analyzeAuditedFiles(t, map[string][]byte{testMainFile: []byte(source)})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" && diagnostic.Line == 12 {
			t.Fatalf("monotone flag did not preserve later-iteration bound: %+v", result.Diagnostics)
		}
	}
}

func TestGuardedItemDoesNotCertifyChangedCounter(t *testing.T) {
	for _, mutation := range []string{
		"LOCAL = 60",
		"IF CHANGE(LOCAL)\nENDIF",
		"PRINTFORM %ITEM_LABEL(LOCAL),CHANGE(LOCAL)%",
		`PRINTFORM "%CHANGE(LOCAL)%"`,
		`PRINTFORMS "%CHANGE(LOCAL)%"`,
		`PRINTS STRFORM("%CHANGE(LOCAL)%")`,
		"EXTERNAL++",
		"DOTRAIN 0",
	} {
		t.Run(mutation, func(t *testing.T) {
			source := strings.Replace(guardedItemSource, "ITEM_COUNT++", mutation, 1)
			_, audit := analyzeAuditedFiles(t, map[string][]byte{
				testMainFile:  []byte(source),
				"names.erb":   []byte(guardedItemHelper),
				"aliases.erh": []byte("#DIM REF EXTERNAL\n"),
			})
			for _, outcome := range audit.ProofOutcomes {
				if filepath.Base(outcome.File) == testMainFile && outcome.Code == "ERA164" && outcome.Reason == "certified-access-in-bounds" {
					t.Fatalf("unverified mutation certified safety: %+v", outcome)
				}
			}
		})
	}
}

func analyzeAuditedFiles(t *testing.T, files map[string][]byte) (Result, analyzer.AnalysisAudit) {
	t.Helper()
	root := t.TempDir()
	return analyzeAuditFiles(t, root, files)
}
