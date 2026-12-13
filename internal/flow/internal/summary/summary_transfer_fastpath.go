package summary

import (
	"github.com/prepaser/eracheck/internal/model"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func summaryTransferIsInert(ir flowir.Statement, invocations []flowcall.SummaryInvocation, in flowvalue.Env) bool {
	st := ir.Statement()
	switch st.Kind {
	case model.StatementEmpty:
		if st.Command != "" || st.Operands != "" || st.Name != "" {
			return false
		}
	case model.StatementLabel:
		if st.Command != "" || st.Operands != "" || st.Name == "" || st.TokenCount != 2 {
			return false
		}
	case model.StatementCommand:
		if st.Operands != "" || st.TokenCount != 1 || floweval.InvalidatesAbstractState(st) ||
			floweval.BuiltinFlowTransfer(st.Command) != contracts.BuiltinTransferNone {
			return false
		}
		switch st.Command {
		case "ELSE", "ENDIF", "CASEELSE", "ENDSELECT":
		default:
			return false
		}
	default:
		return false
	}
	if len(invocations) != 0 || len(ir.CachedCallNames()) != 0 {
		return false
	}
	if _, ok := ir.CachedAssignment(); ok {
		return false
	}
	if _, delta := ir.CachedIncrement(); delta != 0 {
		return false
	}
	for _, family := range [...]model.RuntimeEffectFamily{
		model.RuntimeEffectVariable,
		model.RuntimeEffectCharacter,
		model.RuntimeEffectNamedVariable,
	} {
		if _, ok := ir.RuntimeEffect(0, family); ok {
			return false
		}
	}
	if disabled, ok := flowvalue.AbstractLookup(in, flowvalue.AbstractDisabledPrefix+st.Command); ok && disabled.IsConstant() {
		return false
	}
	return true
}
