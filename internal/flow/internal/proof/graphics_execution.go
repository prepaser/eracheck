package proof

import (
	"fmt"
	"math"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type certifiedGraphicsState struct {
	flowstate.Reader
	verify func(string, flowvalue.Value) bool
}

func (s certifiedGraphicsState) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, found := s.Reader.LookupFact(key)
	if !found || !s.verify(key.Name, value) {
		return flowvalue.Unknown(), false
	}
	return value, true
}

func (c abstractCheckContext) graphicsExecution(at int, node flowcfg.Node, name string, args []flowir.OperandIR, state flowstate.Reader) domainOutcome {
	name = flowir.Key(name)
	if name != "GCREATE" || len(args) != 3 || c.runtimeProof == nil || state == nil ||
		!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) ||
		flowcfg.CfgNodeIR(node).MetadataBuiltinShadowed(name) || floweval.LegacyWinAPIGraphicsGuard(name, state) {
		return domainOutcome{}
	}
	for _, arg := range args {
		if !arg.Parsed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, arg, state)) {
			return domainOutcome{}
		}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	sequential := cloneSequentialDiagnosticState(state)
	values := make([]flowvalue.Value, len(args))
	kernelValues := make([]pkexpr.Value, len(args))
	for i, arg := range args {
		value, known := c.verifiedSequentialOperand(at, statement, arg, sequential)
		if !known || !value.IsConstant() {
			return domainOutcome{}
		}
		values[i] = value
		kernelValues[i] = flowcertificate.KernelProofValue(value)
	}
	verified := certifiedGraphicsState{Reader: sequential, verify: func(key string, value flowvalue.Value) bool {
		return c.FactLineage().VerifyResourceOrigin(at, key, value)
	}}
	if !provablyReadsBuiltinValidation(name, values, verified) {
		return domainOutcome{}
	}
	lookup := func(_ string, key string) (pkexpr.Value, bool) {
		value, ok := verified.LookupFact(flowstate.NewFactKey(key))
		return flowcertificate.KernelProofValue(value), ok
	}
	if !pkexpr.DefinitelyInvalidBuiltinCallWithState(name, kernelValues, flowcertificate.KernelProofProfile(state), lookup, nil) {
		return domainOutcome{}
	}
	first := 0
	for _, index := range []int{1, 2} {
		if values[index].Min < math.MinInt32 || values[index].Min > math.MaxInt32 {
			first = index
			break
		}
	}
	if first == 0 {
		for _, index := range []int{1, 2} {
			if values[index].Min < 1 || values[index].Min > 8192 {
				first = index
				break
			}
		}
	}
	if first == 0 {
		return domainOutcome{}
	}
	return domainOutcome{
		Outcome: execution.Failure(execution.Runtime, 3), failure: domainGraphics, name: name,
		message: fmt.Sprintf("argument %d for built-in method %q must be in range 1..8192", first+1, name),
	}
}

func (c abstractCheckContext) graphicsNestedExpressionFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if execution.Inspect(operand)&execution.Call == 0 {
		return false
	}
	calls := 0
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		if c.namePolicy.Equal(pkpolicy.NameFunctions, operand.Arena.SymbolValue(call.Symbol()), "GCREATE") {
			calls++
		}
	})
	if calls != 1 {
		return false
	}
	return c.reachedNestedFault(at, node, operand, state, func(current flowir.OperandIR) bool {
		call, ok := current.Node()
		if !ok || call.Kind != model.ExprCall {
			return false
		}
		name := current.Arena.SymbolValue(call.Symbol())
		if !c.namePolicy.Equal(pkpolicy.NameFunctions, name, "GCREATE") {
			return false
		}
		ids := current.Arena.ArgSpan(call.Left, call.Count)
		args := make([]flowir.OperandIR, len(ids))
		for i, id := range ids {
			args[i] = current.Subexpression(id)
		}
		outcome := c.graphicsExecution(at, node, name, args, state)
		if outcome.Failed() {
			c.outcomes.recordDomain(at, outcome)
		}
		return outcome.Stops()
	})
}

func (c abstractCheckContext) reportGraphicsFailure(at int, node flowcfg.Node) bool {
	outcome, ok := evidenceAt[domainOutcome](c.outcomes, at)
	if !ok || !outcome.Failed() || outcome.failure&domainGraphics == 0 || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		if check.PreconditionBuiltin == outcome.name && check.Candidate.Code == "ERA178" && !check.OnConstruction {
			check.Candidate.Message = outcome.message
			check.Suppressed = false
			return true
		}
	}
	Add(c.result, node.Location(), contracts.Error, "ERA178", outcome.message)
	return true
}
