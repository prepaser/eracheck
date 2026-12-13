package eval

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TransferMixedOutputCall(ir flowir.Statement, state flowstate.Editor, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities) bool {
	if runtime == nil || runtime.CfgAuthority == nil || !flowir.PrintValueCommand(ir.Statement().Command) || len(invocations) != 1 {
		return false
	}
	invocation := invocations[0]
	summary, ok := effects[invocation.Target]
	if !ok || invocation.Optional || invocation.Tail || invocation.BuiltinEffect != 0 || !flowcertificate.RuntimeFactCertifiedSummary(summary) ||
		summary.Capability == nil || !summary.Capability.ValidForRevision(summary.SourceRevision) {
		return false
	}
	callee, revision, ok := engine.CurrentCallee(runtime.CfgAuthority, invocation.Target)
	if !ok || !summary.SourceRevision.Matches(revision) || !summary.Capability.ValidForSource(callee) {
		return false
	}
	operands := ir.CachedOperands().Slice()
	if evaluated, parsed := ir.CachedEvaluatedOperands(); parsed && evaluated.Len() != 0 {
		operands = evaluated.Slice()
	}
	if len(operands) < 2 || !operands[0].Parsed {
		return false
	}
	call, ok := operands[0].Node()
	if !ok || call.Kind != model.ExprCall || int(call.Count) != len(invocation.Args) || int(call.Count) != summary.ParameterCount ||
		!ir.NamePolicy().Equal(pkpolicy.NameFunctions, operands[0].Arena.SymbolValue(call.Symbol()), invocation.Target) {
		return false
	}
	for _, arg := range operands[0].Arena.ArgSpan(call.Left, call.Count) {
		if !flowcertificate.ConstantCallActual(operands[0].Arena, arg) {
			return false
		}
	}
	for _, operand := range operands[1:] {
		if !operand.Parsed || !mixedOutputNumericExpression(operand.Arena, operand.Expression) {
			return false
		}
	}
	ApplyStaticPrivateCallState(ir, state, summary, invocation, true, runtime)
	ApplyFunctionEffectStateForIR(ir, state, summary, invocation, false, runtime)
	ApplyStaticPrivateCallPost(ir, state, summary, invocation, true, runtime)
	for _, operand := range operands[1:] {
		value := evalAbstractMutableIDWithRuntime(operand.Arena, operand.Expression, state, runtime, model.StatementID(ir.Index()))
		if !value.Tracked() {
			state.ClearMutableFacts()
			return true
		}
	}
	InvalidateLineCountAfterOutput(ir.Statement().Command, state)
	return true
}

func mixedOutputNumericExpression(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprUnary:
		return mixedOutputNumericExpression(arena, node.Left)
	case model.ExprBinary:
		return mixedOutputNumericExpression(arena, node.Left) && mixedOutputNumericExpression(arena, node.Right)
	case model.ExprConditional:
		return mixedOutputNumericExpression(arena, node.Left) && mixedOutputNumericExpression(arena, node.Right) && mixedOutputNumericExpression(arena, node.Third)
	case model.ExprArray:
		for _, arg := range arena.ArgSpan(node.Left, node.Count) {
			if !mixedOutputNumericExpression(arena, arg) {
				return false
			}
		}
		return true
	}
	return false
}
