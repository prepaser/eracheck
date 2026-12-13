package eval

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func LoadTimeLegacyGetbitParseFailure(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) bool {
	engine := ResourceContractEngine(state)
	if arena == nil || !arena.Contains(id) || engine != "emuera-1824" && engine != "common" {
		return false
	}
	source := flowir.ExpressionSourceID(arena, id)
	if !strings.Contains(strings.ToUpper(source), "GETBIT") {
		return false
	}
	ref := flowir.ExprRef{Arena: arena, ID: id}
	certificate := BuildSourceProofCertificate(ref, state, source)
	return pkexpr.HasLegacyGetbitParseFailure(flowcertificate.KernelProofCertificate(certificate))
}

func LoadTimeKnownNonDivisionFailure(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	if !loadTimeNonDivisionCandidate(arena, id, 0) {
		return false
	}
	ref := flowir.ExprRef{Arena: arena, ID: id}
	certificate := BuildSourceProofCertificate(ref, state, flowir.ExpressionSourceID(arena, id))
	return pkexpr.HasLoadTimeKnownNonDivisionFailure(flowcertificate.KernelProofCertificate(certificate))
}

func loadTimeNonDivisionCandidate(arena *flowir.Arena, id model.ExprID, depth int) bool {
	if depth >= 64 || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprCall:
		switch flowir.Key(arena.SymbolValue(node.Symbol())) {
		case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE", "UNICODEBYTE", "TOSTR", "COLOR_FROMRGB":
			return true
		}
	case model.ExprUnary:
		return loadTimeNonDivisionCandidate(arena, node.Left, depth+1)
	case model.ExprBinary:
		return loadTimeNonDivisionCandidate(arena, node.Left, depth+1) || loadTimeNonDivisionCandidate(arena, node.Right, depth+1)
	case model.ExprConditional:
		return loadTimeNonDivisionCandidate(arena, node.Left, depth+1) || loadTimeNonDivisionCandidate(arena, node.Right, depth+1) ||
			loadTimeNonDivisionCandidate(arena, node.Third, depth+1)
	}
	return false
}
