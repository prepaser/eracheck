package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type displayFact struct {
	at    int
	value int
}

func displayValueVerifier(verifier *runtimeFactLineageVerifier) func(int) (int, bool) {
	var facts map[string]displayFact
	var linear []bool
	linearChecked := false
	return func(at int) (int, bool) {
		if verifier == nil || verifier.proof == nil || at < 0 || at >= len(verifier.nodes) {
			return 0, false
		}
		node := verifier.nodes[at]
		ir := flowcfg.CfgNodeIR(node)
		operand := ir.CachedExpression()
		expression, parsed := operand.Node()
		if node.Command() != "SKIPDISP" || node.UncertainOperands || ir.UncertainOperands() || !parsed || expression.Kind != model.ExprName {
			return displayProvenValue(verifier, at)
		}
		policy := verifier.proof.NamePolicy
		name := flowir.StateName(policy, pkpolicy.NameVariables, operand.Arena.SymbolValue(expression.Symbol()))
		state, reached := verifier.states.Reader(at)
		if !reached {
			return 0, false
		}
		statement := model.StatementID(ir.Index())
		preview := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, verifier.proof, statement)
		if !preview.IsConstant() {
			return 0, false
		}
		if previous, ok := facts[name]; ok && previous.value == preview.Min {
			if !linearChecked {
				cfg := pklineage.CFGCertificate{Nodes: verifier.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
					NamePolicy: verifier.proof.NamePolicy, SyntaxPolicy: verifier.proof.SyntaxPolicy,
					Profile: verifier.proof.Profile, Authority: verifier.proof.CfgAuthority}
				linear = pklineage.RuntimeStraightLineEdges(cfg)
				linearChecked = true
			}
			if displayFactPreserved(verifier, linear, previous.at, at, name) {
				context := abstractCheckContext{runtimeProof: verifier.proof, functionName: flowir.StatementFunctionOwner(ir)}
				if value, valid := context.verifyRuntimeOperandValue(statement, operand, state, preview); valid {
					facts[name] = displayFact{at: at, value: value.Min}
					return value.Min, true
				}
			}
		}
		value, valid := displayProvenValue(verifier, at)
		if valid {
			owner := flowir.StatementFunctionOwner(ir)
			shape, known := verifier.proof.CertificateVariableShape(owner, name)
			if known && shape.IsNumericScalar() {
				if facts == nil {
					facts = make(map[string]displayFact)
				}
				facts[name] = displayFact{at: at, value: value}
			}
		}
		return value, valid
	}
}

func displayFactPreserved(verifier *runtimeFactLineageVerifier, linear []bool, from, to int, name string) bool {
	if from >= to || to >= len(verifier.nodes) || len(linear) != len(verifier.nodes) {
		return false
	}
	policy := verifier.proof.NamePolicy
	for index := from; index < to; index++ {
		node := verifier.nodes[index]
		ir := flowcfg.CfgNodeIR(node)
		if !linear[index] || node.Command() != "SKIPDISP" || node.UncertainOperands || ir.UncertainOperands() {
			return false
		}
		operand := ir.CachedExpression()
		expression, ok := operand.Node()
		if !ok || expression.Kind != model.ExprInteger && (expression.Kind != model.ExprName ||
			!policy.Equal(pkpolicy.NameVariables, operand.Arena.SymbolValue(expression.Symbol()), name)) {
			return false
		}
	}
	return true
}

func displayFlagsNarrowed(previous, next []flowcfg.SkipDisplayState, previouslyReached, reached []bool) bool {
	for at, state := range previous {
		if reached[at] && (!previouslyReached[at] || (state.IsOff() || state == flowcfg.SkipDisplayOn) && next[at] != state) {
			return false
		}
	}
	return true
}

func displayProvenValue(verifier *runtimeFactLineageVerifier, at int) (int, bool) {
	if verifier == nil || verifier.proof == nil || at < 0 || at >= len(verifier.nodes) {
		return 0, false
	}
	node := verifier.nodes[at]
	ir := flowcfg.CfgNodeIR(node)
	if node.UncertainOperands || ir.UncertainOperands() {
		return 0, false
	}
	operand := ir.CachedExpression()
	state, reached := verifier.states.Reader(at)
	if !reached || !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		return 0, false
	}
	statement := model.StatementID(ir.Index())
	preview := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, verifier.proof, statement)
	if !preview.IsConstant() {
		return 0, false
	}
	expression := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	verified := verifier.VerifyExpression(at, expression)
	if !verified && abstractConditionCommand(node.Command()) {
		verified, _ = verifier.VerifyIncomingConditionWithReason(at, expression, preview.Dependencies)
	}
	if !verified {
		return 0, false
	}
	context := abstractCheckContext{runtimeProof: verifier.proof, functionName: flowir.StatementFunctionOwner(ir)}
	value, ok := context.verifyRuntimeOperandValue(statement, operand, state, preview)
	return value.Min, ok
}
