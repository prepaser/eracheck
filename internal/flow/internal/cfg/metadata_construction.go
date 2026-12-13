package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func constructionTransfer(node Node, cycles *metadataCycleIndex, at int, state flowstate.State, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities, skip SkipDisplayState) (flowstate.State, bool) {
	if AbsentOptionalCallPreserves(node, runtime) {
		return state.CloneAbstractState(), true
	}
	if transferred, ok := replaceConstructionTransfer(node, cycles, at, state, effects, invocations, runtime, skip); ok {
		return transferred, true
	}
	return metadataConstructionTransfer(node, cycles, at, state, runtime, skip)
}

func replaceConstructionTransfer(node Node, cycles *metadataCycleIndex, at int, state flowstate.State, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities, skip SkipDisplayState) (flowstate.State, bool) {
	ir := CfgNodeIR(node)
	modes, ok := floweval.ReplaceConstructionMutations(ir, state, runtime)
	if !ok {
		return nil, false
	}
	loadTime := runtime.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	if !loadTime && cycles.mayRepeat(at) {
		widened := state.CloneAbstractState()
		widened.ClearMutableFacts()
		return widened, true
	}
	command := node.Command()
	if skip == skipDisplayOff || !flowir.PrintStringExpressionCommand(command) && !flowir.PrintValueCommand(command) {
		return nil, false
	}
	skipped := state.CloneAbstractState()
	if !loadTime {
		constructed := state.CloneAbstractState()
		for _, mode := range modes {
			floweval.EvalAbstractStateID(mode.Arena, mode.Expression, floweval.Context{
				Reader: constructed, Editor: constructed, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
			})
		}
		skipped = skipped.JoinAbstractState(constructed)
	}
	if skip == SkipDisplayOn {
		return skipped, true
	}
	active := transferAbstractState(node, state, effects, invocations, runtime)
	return skipped.JoinAbstractState(active), true
}

func metadataConstructionTransfer(node Node, cycles *metadataCycleIndex, at int, state flowstate.State, runtime *flowcertificate.SourceAuthorities, skip SkipDisplayState) (flowstate.State, bool) {
	if runtime == nil || runtime.CfgAuthority == nil ||
		(runtime.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("NO") && runtime.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES")) ||
		floweval.ResourceContractEngine(state) != "emuera-em" {
		return nil, false
	}
	ir := CfgNodeIR(node)
	if ir.UncertainOperands() || node.StringMayAlias || node.RawStringAssignment {
		return nil, false
	}
	command := node.Command()
	output := flowir.PrintValueCommand(command) || flowir.PrintStringExpressionCommand(command)
	calls, target, resultString, ok := metadataStatementExpressions(node, state, runtime)
	if !ok {
		return nil, false
	}
	owner := flowir.StatementFunctionOwner(ir)
	policy := ir.NamePolicy()
	folded := make([]bool, len(calls))
	for index, call := range calls {
		name, args := call.name, call.arguments
		if name != "GETNUM" && name != "ERDNAME" ||
			!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) || ir.MetadataBuiltinShadowed(name) {
			return nil, false
		}
		first, firstOK := args[0].Node()
		if !firstOK || first.Kind != model.ExprName && (first.Kind != model.ExprArray || first.Count != 1) {
			return nil, false
		}
		folded[index] = metadataFoldedKey(args[1], name == "ERDNAME", ir, state, runtime, owner)
		if !folded[index] {
			key, valid := args[1].Node()
			if !valid || key.Kind != model.ExprName || call.conditional {
				return nil, false
			}
			keyName := args[1].Arena.SymbolValue(key.Symbol())
			shape, known := runtime.CertificateVariableShape(owner, keyName)
			if !known || !shape.ValidFor(owner, keyName, policy.Revision(), runtime.SyntaxPolicy.Revision(), runtime.Profile) ||
				(name == "GETNUM" && !shape.IsStringScalar() || name == "ERDNAME" && !shape.IsNumericScalar()) {
				return nil, false
			}
		}
		if _, _, _, ok := inputArrayDeclaration(owner, args[0].Arena.SymbolValue(first.Symbol()), policy, runtime); !ok {
			return nil, false
		}
		if folded[index] && runtime.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES") {
			continue
		}
		mutationName, ok := metadataIncrementTarget(args[2])
		if !ok {
			mode, valid := args[2].Node()
			if !valid || mode.Kind != model.ExprInteger {
				return nil, false
			}
		}
		if mutationName == "" {
			continue
		}
		targetName, ok := policy.Normalize(pkpolicy.NameVariables, mutationName)
		if !ok {
			return nil, false
		}
		shape, ok := runtime.CertificateVariableShape(owner, targetName)
		if !ok || !shape.ValidFor(owner, targetName, policy.Revision(), runtime.SyntaxPolicy.Revision(), runtime.Profile) ||
			shape.IsConstant() || !shape.IsNumericScalar() {
			return nil, false
		}
	}
	if target != "" {
		shape, known := runtime.CertificateVariableShape(owner, target)
		scalar := known && shape.ValidFor(owner, target, policy.Revision(), runtime.SyntaxPolicy.Revision(), runtime.Profile) &&
			!shape.IsConstant() && (resultString && shape.IsStringScalar() || !resultString && shape.IsNumericScalar())
		if !scalar {
			_, isString, mutable, known := inputArrayDeclaration(owner, target, policy, runtime)
			if !known || !mutable || isString != resultString {
				return nil, false
			}
		}
	}
	finish := func(out flowstate.State) flowstate.State {
		switch command {
		case "GETNUM":
			flowstate.DeleteAbstractWriteFact(out, "RESULT")
		case "ERDNAME":
			flowstate.DeleteAbstractWriteFact(out, "RESULTS")
		default:
			if target != "" {
				assignment, _ := ir.CachedAssignment()
				name := flowcertificate.ScopedVariableName(out, policy, target)
				if reference, ok := assignment.Target.Node(); ok && reference.Kind == model.ExprArray {
					for i := range int(reference.Count) {
						index := assignment.Target.Arena.ArgumentAt(int(reference.Left) + i)
						if floweval.ExpressionHasUnsafeCall(assignment.Target.Arena, index, out) {
							out.ClearMutableFacts()
							break
						}
						floweval.EvalAbstractStateID(assignment.Target.Arena, index, floweval.Context{
							Reader: out, Editor: out, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
						})
					}
					flowstate.InvalidateAbstractArrayFacts(out, flowvalue.AbstractArrayPrefix+name+":")
				}
				floweval.InvalidateReferenceWriteAliases(assignment.Target, out)
				flowstate.DeleteAbstractWriteFact(out, name)
			} else if skip != SkipDisplayOn {
				floweval.InvalidateLineCountAfterOutput(command, out)
			}
		}
		return out
	}
	if runtime.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES") {
		out := state.CloneAbstractState()
		if !output || skip != SkipDisplayOn {
			active := out.CloneAbstractState()
			for index, call := range calls {
				if !folded[index] {
					mode := call.arguments[2]
					floweval.EvalAbstractStateID(mode.Arena, mode.Expression, floweval.Context{
						Reader: active, Editor: active, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
					})
				}
			}
			if !output || skip == skipDisplayOff {
				out = active
			} else {
				out = out.JoinAbstractState(active)
			}
		}
		return finish(out), true
	}
	if cycles.mayRepeat(at) {
		widened := state.CloneAbstractState()
		widened.ClearMutableFacts()
		return widened, true
	}
	constructed := state.CloneAbstractState()
	for index, call := range calls {
		if !folded[index] {
			continue
		}
		mode := call.arguments[2]
		floweval.EvalAbstractStateID(mode.Arena, mode.Expression, floweval.Context{
			Reader: constructed, Editor: constructed, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
		})
	}
	joined := state.JoinAbstractState(constructed)
	if !output || skip != SkipDisplayOn {
		active := joined.CloneAbstractState()
		for index, call := range calls {
			if !folded[index] {
				mode := call.arguments[2]
				floweval.EvalAbstractStateID(mode.Arena, mode.Expression, floweval.Context{
					Reader: active, Editor: active, RuntimeProof: runtime, Statement: model.StatementID(ir.Index()),
				})
			}
		}
		if !output || skip == skipDisplayOff {
			joined = active
		} else {
			joined = joined.JoinAbstractState(active)
		}
	}
	return finish(joined), true
}

func metadataFoldedKey(operand flowir.OperandIR, numeric bool, ir flowir.Statement, state flowstate.Reader, runtime *flowcertificate.SourceAuthorities, owner string) bool {
	node, ok := operand.Node()
	if !ok || node.Kind == model.ExprString && node.FormattedDynamic() {
		return false
	}
	if node.Kind == model.ExprInteger || node.Kind == model.ExprString {
		return numeric == (node.Kind == model.ExprInteger)
	}
	if node.Kind == model.ExprName {
		name := operand.Arena.SymbolValue(node.Symbol())
		shape, known := runtime.CertificateVariableShape(owner, name)
		return known && shape.ValidFor(owner, name, ir.NamePolicy().Revision(), runtime.SyntaxPolicy.Revision(), runtime.Profile) &&
			shape.IsConstant() && (numeric && shape.IsNumericScalar() || !numeric && shape.IsStringScalar())
	}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, state, operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: runtime, Owner: owner, Statement: model.StatementID(ir.Index())}, owner,
	)
	kernel := flowcertificate.KernelProofCertificate(certificate)
	if !pkexpr.CertifiesLiteralReduction(kernel) {
		return false
	}
	value, valid := pkexpr.Verify(kernel)
	return valid && (numeric && value.Kind == pkexpr.IntegerValue || !numeric && value.Kind == pkexpr.StringValue)
}

type metadataCycleIndex struct {
	edges  []flowgraph.EdgeSet
	cyclic []bool
}

func (c *metadataCycleIndex) mayRepeat(at int) bool {
	if c == nil || at < 0 || at >= len(c.edges) {
		return true
	}
	if c.cyclic == nil {
		c.cyclic = metadataCycleMembership(c.edges)
	}
	return c.cyclic[at]
}

func metadataCycleMembership(edges []flowgraph.EdgeSet) []bool {
	indices := make([]int, len(edges))
	low := make([]int, len(edges))
	onStack := make([]bool, len(edges))
	cyclic := make([]bool, len(edges))
	stack := make([]int, 0, len(edges))
	index := 0
	var visit func(int)
	visit = func(node int) {
		index++
		indices[node], low[node] = index, index
		stack = append(stack, node)
		onStack[node] = true
		for i := 0; i < edges[node].Len(); i++ {
			next := edges[node].At(i)
			if next < 0 || next >= len(edges) {
				continue
			}
			if next == node {
				cyclic[node] = true
			}
			if indices[next] == 0 {
				visit(next)
				low[node] = min(low[node], low[next])
			} else if onStack[next] {
				low[node] = min(low[node], indices[next])
			}
		}
		if low[node] != indices[node] {
			return
		}
		component := stack
		for {
			last := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			onStack[last] = false
			if last == node {
				break
			}
		}
		if len(component)-len(stack) > 1 {
			for _, member := range component[len(stack):] {
				cyclic[member] = true
			}
		}
	}
	for node := range edges {
		if indices[node] == 0 {
			visit(node)
		}
	}
	return cyclic
}
