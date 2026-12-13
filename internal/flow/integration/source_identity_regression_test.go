package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func analyzeSourceIdentityWithEmuera(t *testing.T, source string) (analyzer.Result, analyzer.AnalysisAudit) {
	t.Helper()
	root := t.TempDir()
	return analyzeAuditFiles(t, root, map[string][]byte{
		testMainFile:  []byte(source),
		".eracheckrc": []byte("engine=emuera-em\n"),
	})
}

func sourceDigest(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}

func TestStaticDataTableLiteralPreservesCandidateIdentity(t *testing.T) {
	source := `@ADD(ARG)
#FUNCTION
#DIM DYNAMIC adjustmentValue
#DIM DYNAMIC ROW
adjustmentValue = 950
IF DT_SELECT(@"records", @"chara = {ARG} and type = 41")
ROW = RESULT:1
DT_CELL_SET @"records", ROW, "severity", DT_CELL_GET(@"records", ROW, "severity",1)+adjustmentValue, 1
SIF DT_CELL_GET(@"records", ROW, "severity",1) <= 0
DT_ROW_REMOVE "records", ROW
ELSE
SIF adjustmentValue < 0
RETURNF
{
DT_ROW_ADD @"records",
"chara", ARG,
"part", 0,
"type", 41,
"severity", adjustmentValue,
}
ENDIF
SIF adjustmentValue <= 0
RETURNF
`
	result, audit := analyzeSourceIdentityWithEmuera(t, source)
	finalLine := strings.Count(source[:strings.Index(source, "SIF adjustmentValue <= 0")], "\n") + 1
	cellLine := strings.Count(source[:strings.Index(source, "SIF DT_CELL_GET")], "\n") + 1
	var found bool
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Line != finalLine || outcome.Kind != "condition" {
			continue
		}
		if outcome.Expression != "adjustmentValue <= 0" {
			t.Fatalf("final candidate expression rebound: %#v", outcome)
		}
		if outcome.SourceSHA256 != sourceDigest(source) {
			t.Fatalf("final candidate source digest mismatch: %#v", outcome)
		}
		found = true
	}
	if !found {
		t.Fatalf("final candidate missing from audit: %#v", audit.ProofOutcomes)
	}
	for _, suppression := range audit.LineageSuppressions {
		if suppression.Line == finalLine && suppression.FailureLine == cellLine {
			t.Fatalf("final candidate retained historical source mismatch: %#v", suppression)
		}
	}
	if !summaryHasProvenFalseCondition(result, finalLine) {
		t.Fatalf("valid DT_SELECT lost the unrelated scalar: %#v", result.Diagnostics)
	}
	unknown, _ := analyzeSourceIdentityWithEmuera(t, strings.Replace(source, "adjustmentValue = 950", "adjustmentValue = ARG", 1))
	if summaryHasProvenFalseCondition(unknown, finalLine) {
		t.Fatal("an unknown adjustment value was certified as positive")
	}
}

func TestStaticDataTableLiteralPreservesUnrelatedScalar(t *testing.T) {
	result, _ := analyzeSourceIdentityWithEmuera(t, `@MAIN
#DIM DYNAMIC VALUE
VALUE = 950
SIF DT_CELL_GET(@"records", 0, "severity", 1) <= 0
DT_ROW_REMOVE @"records", 0
SIF VALUE <= 0
RETURN
`)
	if !summaryHasProvenFalseCondition(result, 6) {
		t.Fatalf("static DataTable argument blocked scalar preservation: %#v", result.Diagnostics)
	}
}

func TestStaticDataTableReadWithUnknownRowPreservesScalar(t *testing.T) {
	result, _ := analyzeSourceIdentityWithEmuera(t, "@MAIN\n#DIM ADJUSTMENT_VALUE\nADJUSTMENT_VALUE = 950\nSIF DT_CELL_GET(@\"records\", LOCAL, \"severity\", 1) <= 0\nPRINTL effect\nIF ADJUSTMENT_VALUE <= 0\nPRINTL body\nENDIF\n")
	if !summaryHasProvenFalseCondition(result, 6) {
		t.Fatalf("unknown read-only row invalidated a private scalar: %+v", result.Diagnostics)
	}
}
