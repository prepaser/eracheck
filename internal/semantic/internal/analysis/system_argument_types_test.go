package analysis

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func hasCandidateText(result model.SemanticResult, code, text string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code && strings.Contains(candidate.Message, text) {
			return true
		}
	}
	for _, check := range result.RuntimeChecks {
		if !check.Suppressed && check.Candidate.Code == code && strings.Contains(check.Candidate.Message, text) {
			return true
		}
	}
	return false
}

func TestVARSIZEDimensionUsesExpressionOwnerAndSystemArrays(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": `@F
#DIMS USER_A, 2, 2
#DIM USER_N
USER_N = VARSIZE("USER_A", 1)
USER_N = VARSIZE("RESULT", 0)
USER_N = VARSIZE("RESULT", 1)
RETURN
@MAIN
#DIM USER_A, 1
#DIM USER_N
CALL F
USER_N = VARSIZE("RESULT", 1)
`}, "emuera-em")
	issues := arrayContractDiagnostics(result)
	if len(issues) != 2 || issues[0].At.Line != 6 || issues[1].At.Line != 12 {
		t.Fatalf("VARSIZE dimension diagnostics = %#v", issues)
	}
}

func TestSystemVariablesParticipateInExpressionArgumentTyping(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, `@F(ARG)
#FUNCTION
RETURNF ARG
@MAIN
#DIM USER_N
USER_N = ABS(RESULTS)
USER_N = F(RESULTS)
`, model.Config{Engine: "emuera-em", World: "closed"})
	if !hasCandidateText(result, "ERA154", "argument 1 for \"F\"") {
		t.Fatalf("string system variable was accepted for numeric function: %#v", result.Candidates)
	}
	if !hasCandidateText(result, "ERA178", "ABS") && !hasCandidateText(result, "ERA154", "ABS") {
		t.Fatalf("string system variable was accepted by ABS: candidates=%#v checks=%#v", result.Candidates, result.RuntimeChecks)
	}
}

func TestZeroParameterHeadersRejectExtraCallArguments(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, `@F
RETURN
@G
#FUNCTION
RETURNF 0
@MAIN
#DIM USER_N
CALL F, 1
USER_N = G(1)
`, model.Config{World: "closed"})
	for _, target := range []string{"F", "G"} {
		if !hasCandidateText(result, "ERA139", target) {
			t.Fatalf("extra argument for zero-parameter %s was accepted: %#v", target, result.Candidates)
		}
	}
}
