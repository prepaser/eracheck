package integration

import (
	"strings"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/analyzer"
)

type historicalRangeFixture struct {
	id, name, file, counter, declaration string
	size, line                           int
	dimensionEvidence                    []proofsource.ConstDeclarationEvidence
	currentReason                        string
}

func historicalRangeSource(fixture historicalRangeFixture) string {
	declaration := fixture.declaration
	switch fixture.name {
	case "TEXT_ARRAY":
		return "@MAIN\n" + declaration + `
FOR INDEX, 0, 10
	CALL PRINT_ITEM, INDEX
	CALL PRINT_ITEM, TEXT_ARRAY:INDEX
	WAIT
	CLEARLINE 2
	CALL PRINT_ITEM, TEXT_ARRAY:INDEX
	SIF TEXT_ARRAY:(INDEX + 1) == ""
		BREAK
NEXT
`
	case "TOKEN_TABLE":
		return "@MAIN\n\n" + declaration + `
FOR INDEX, 0, TABLE_LIMIT
	SIF TOKEN_TABLE:INDEX != ""
		CONTINUE
	FOR INNER, 1, INNER_LIMIT + 1
		SIF LOOKUP_TABLE:INNER == ""
			CONTINUE
		IF STRFIND(TOKEN_TABLE:(INDEX - 1), LOOKUP_TABLE:INNER) != -1
			VARSET TEMP_TOKEN, ""
		ENDIF
	NEXT
NEXT
`
	case "VALUE_TABLE":
		return "@MAIN\n" + declaration + `
FOR LOCAL, 1, 42
	SIF (ARG:1 > 0 && LOCAL > 20) || (ARG:1 < 0 && LOCAL < 21)
		CONTINUE
	LOCAL = LOCAL == LOCAL:2 + 1 ? 21 # LOCAL
	LOCAL:1 = ABL:ARG:@"\@ LOCAL > 20 ? CATEGORY # \@ENTRY{LOCAL > 20 ? LOCAL - 20 # LOCAL}"
	SIF !LOCAL:1 && LOCAL > LOCAL:2
		BREAK
	SIF MATCH(VALUE_TABLE, LOCAL:1)
		CONTINUE
	VALUE_TABLE:LOCAL = LOCAL:1
NEXT
`
	case "TEXT_BUFFER":
		return "@MAIN\n" + declaration + `
FOR INDEX, 0, 35
	SIF TEXT_BUFFER:INDEX == ""
		BREAK
	CALL APPLY_STYLE(SUBSTRING(TEXT_BUFFER:INDEX, START_POS, END_POS))
NEXT
`
	case "LABEL_TABLE":
		return "@MAIN\n#DIM CONST SLOT_LIMIT = 19\n" + declaration + `
#DIM TARGET
#DIM SLOT
#DIM DISPLAYED
FOR SLOT, 0, SLOT_LIMIT
	SIF MEASURE_TABLE:TARGET:SLOT <= 0
		CONTINUE
	IF DISPLAYED == 0
		PRINTFORM Values this session:
		DISPLAYED = 1
	ENDIF
	SIF GROUPMATCH(SLOT, SLOT_FIRST, SLOT_SECOND)
		SETCOLOR COLOR_ACCENT
	PRINTFORM %LABEL_TABLE:SLOT, 7, RIGHT%:%TOSTR(MEASURE_TABLE:TARGET:SLOT) + " units", 11, LEFT%
	RESETCOLOR
NEXT
`
	}
	return "@MAIN\n" + declaration + "\n"
}

func analyzeHistoricalRangeSource(t *testing.T, source string) (Result, analyzer.AnalysisAudit) {
	t.Helper()
	return analyzeAuditedFiles(t, map[string][]byte{
		testMainFile:    []byte(source),
		testGlobalsFile: []byte("#DIM CONST TABLE_LIMIT = 51\n"),
		".eracheckrc":   []byte("engine=emuera-em\n"),
	})
}

func TestHistoricalUnsupportedRangeProofReclassificationFixtures(t *testing.T) {
	fixtures := []historicalRangeFixture{
		{
			id: "text-array-boundary", name: "TEXT_ARRAY", file: "source-01.erb", counter: "INDEX", line: 2,
			declaration: "#DIMS TEXT_ARRAY, 10", size: 10,
			currentReason: "for-body-unverified",
		},
		{
			id: "token-table-boundary", name: "TOKEN_TABLE", file: "source-02.erb", counter: "INDEX", line: 2,
			declaration: "#DIMS TOKEN_TABLE, TABLE_LIMIT", size: 51,
			dimensionEvidence: []proofsource.ConstDeclarationEvidence{{
				Identity: "source-02.erh:2", Source: "#DIM CONST TABLE_LIMIT = 51",
				SHA256: sourceDigest("#DIM CONST TABLE_LIMIT = 51"), Name: "TABLE_LIMIT", Value: 51,
			}},
			currentReason: "for-body-unverified",
		},
		{
			id: "value-table-boundary", name: "VALUE_TABLE", file: "source-03.erb", counter: "LOCAL", line: 2,
			declaration: "#DIM VALUE_TABLE, 41", size: 41,
			currentReason: "for-body-unverified",
		},
		{
			id: "text-buffer-boundary", name: "TEXT_BUFFER", file: "source-04.erb", counter: "INDEX", line: 2,
			declaration: "#DIMS DYNAMIC TEXT_BUFFER, 25", size: 25,
			currentReason: "for-body-unverified",
		},
		{
			id: "label-table-boundary", name: "LABEL_TABLE", file: "source-05.erb", counter: "SLOT", line: 2,
			declaration: `#DIMS CONST LABEL_TABLE = "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r"`, size: 18,
			currentReason: "for-body-unverified",
		},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.id, func(t *testing.T) {
			witness := proofsource.ArrayDeclarationWitness{
				Source: fixture.declaration, File: fixture.file, Line: fixture.line,
				Name: fixture.name, Dimension: 1, Size: fixture.size,
				String: strings.HasPrefix(fixture.declaration, "#DIMS"),
				Digest: sourceDigest(fixture.declaration), DimensionEvidence: fixture.dimensionEvidence,
			}
			if !proofsource.CertifiesArrayDeclarationWithPolicy(witness) {
				t.Fatalf("historical declaration remains unauthenticated: %q", fixture.declaration)
			}
			result, audit := analyzeHistoricalRangeSource(t, historicalRangeSource(fixture))
			found := false
			for _, outcome := range audit.ProofOutcomes {
				if outcome.Code == "ERA164" && outcome.Reason == fixture.currentReason {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("historical source did not produce current proof boundary %q: %+v; diagnostics: %+v", fixture.currentReason, audit.ProofOutcomes, result.Diagnostics)
			}
		})
	}
}
