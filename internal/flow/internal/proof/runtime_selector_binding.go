package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"strconv"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// verifyRuntimeSelectorBinding authenticates a variable character selector
// against the state at the exact use node. The proof kernel receives the
// source-derived CFG and selector lineage; it never trusts the cached value
// by itself.
func (v runtimeFactLineageVerifier) VerifyRuntimeSelectorBinding(
	at int,
	fact, selector string,
	value flowvalue.Value,
) bool {
	_, ok := v.RuntimeSelectorBinding(at, fact, selector, value)
	return ok
}

func (v runtimeFactLineageVerifier) RuntimeSelectorBinding(at int, fact, selector string, value flowvalue.Value) (pklineage.RuntimeSelectorBindingWitness, bool) {
	if v.proof == nil || at < 0 || at >= len(v.nodes) || !value.IsConstant() {
		return pklineage.RuntimeSelectorBindingWitness{}, false
	}
	lineage, ok := v.RuntimeFactLineageWitness(at, selector, value)
	if !ok {
		return pklineage.RuntimeSelectorBindingWitness{}, false
	}
	cfg := graph.CFGCertificate{
		Nodes: v.SourceNodes(), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile,
		Authority:        v.proof.CfgAuthority,
		FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[at])),
	}
	w := pklineage.RuntimeSelectorBindingWitness{
		CFG: cfg, UseNode: at, Fact: fact, Selector: selector,
		SelectorValue: flowcertificate.KernelProofValue(value), SelectorLineage: lineage,
		SourceDigest: pklineage.RuntimeSourceDigest(cfg),
	}
	if selector == "ARG" && floweval.RuntimeCharacterImplicit(fact, v.proof.NamePolicy) {
		target, found := v.states.Reader(at)
		if !found {
			return pklineage.RuntimeSelectorBindingWitness{}, false
		}
		targetValue, found := target.LookupFact(flowstate.NewFactKey("TARGET"))
		if !found || !targetValue.IsConstant() || targetValue.Min != value.Min {
			return pklineage.RuntimeSelectorBindingWitness{}, false
		}
		targetLineage, valid := v.RuntimeFactLineageWitness(at, "TARGET", targetValue)
		if !valid {
			return pklineage.RuntimeSelectorBindingWitness{}, false
		}
		w.TargetLineage = &targetLineage
	}
	verification := pklineage.DiagnoseRuntimeSelectorBinding(w)
	return w, verification.Certified
}

func (v runtimeFactLineageVerifier) SelectorAssignment(index int, fact string) (pklineage.RuntimeFactTransition, bool) {
	if !floweval.CharacterArrayIdentityFact(fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(v.nodes[index])
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	arena := assignment.Target.Arena
	node := arena.NodeAt(assignment.Target.Expression)
	if node.Kind == model.ExprName && v.proof != nil && v.proof.Runtime.SystemNoTarget == model.TriDisabled {
		state, reached := v.states.Reader(index)
		if !reached {
			return pklineage.RuntimeFactTransition{}, false
		}
		name := arena.SymbolValue(node.Symbol())
		if slot, character, known := flowstate.CharacterScalarTarget(state, name); !character || !known || slot != fact {
			return pklineage.RuntimeFactTransition{}, false
		}
		return v.selectorAssignmentTransition(index, ir, fact, assignment.Value, "TARGET")
	}
	if node.Kind != model.ExprArray || node.Count == 0 {
		return pklineage.RuntimeFactTransition{}, false
	}
	base := flowir.Key(arena.SymbolValue(node.Symbol()))
	if normalized, ok := v.proof.NamePolicy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())); ok {
		base = normalized
	}
	rank, known := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, v.proof.NamePolicy)
	if !known || int(node.Count) != rank && int(node.Count) != rank+1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	parts := strings.Split(strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix), ":")
	if parts[0] != base || len(parts) < 2 {
		return pklineage.RuntimeFactTransition{}, false
	}
	implicitFact := floweval.RuntimeCharacterImplicit(fact, v.proof.NamePolicy)
	factIndexes := len(parts) - 1
	if factIndexes != rank && factIndexes != rank+1 || factIndexes == rank && !implicitFact || factIndexes == rank+1 && implicitFact {
		return pklineage.RuntimeFactTransition{}, false
	}
	implicitSource := int(node.Count) == rank
	if implicitSource {
		factOffset := 1
		if !implicitFact {
			factOffset = 2
		}
		for i := 0; i < int(node.Count); i++ {
			index := arena.NodeAt(arena.ArgumentAt(int(node.Left) + i))
			if index.Kind != model.ExprInteger || strconv.Itoa(index.Integer()) != parts[i+factOffset] {
				return pklineage.RuntimeFactTransition{}, false
			}
		}
	} else {
		for i := 1; i < int(node.Count); i++ {
			index := arena.NodeAt(arena.ArgumentAt(int(node.Left) + i))
			part := parts[i]
			if factIndexes == rank+1 {
				part = parts[i+1]
			}
			if index.Kind == model.ExprInteger && strconv.Itoa(index.Integer()) != part {
				return pklineage.RuntimeFactTransition{}, false
			}
		}
	}
	first := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
	selector := "TARGET"
	if !implicitSource && first.Kind != model.ExprName && first.Kind != model.ExprInteger {
		return pklineage.RuntimeFactTransition{}, false
	}
	if !implicitSource && first.Kind == model.ExprName {
		selector = flowir.Key(arena.SymbolValue(first.Symbol()))
		if selector != "TARGET" && selector != "ARG" {
			return pklineage.RuntimeFactTransition{}, false
		}
	} else if implicitSource {
		selector = "TARGET"
	}
	return v.selectorAssignmentTransition(index, ir, fact, assignment.Value, selector)
}

func (v runtimeFactLineageVerifier) selectorAssignmentTransition(index int, ir flowir.Statement, fact string, rhs flowir.OperandIR, selector string) (pklineage.RuntimeFactTransition, bool) {
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(selector))
	if !found {
		return pklineage.RuntimeFactTransition{}, false
	}
	binding, valid := v.RuntimeSelectorBinding(index, fact, selector, value)
	if !valid {
		return pklineage.RuntimeFactTransition{}, false
	}
	result := floweval.EvalAbstractID(rhs.Arena, rhs.Expression, nil)
	if !result.Tracked() {
		return pklineage.RuntimeFactTransition{}, false
	}
	w := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactDirectAssignment,
		NamePolicy:   v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy,
		Source:       v.proof.Source(ir), Fact: fact, Target: strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix),
		Value: flowcertificate.KernelProofValue(result), Selector: &binding, Declarations: v.RuntimeFactStatementDeclarations(v.nodes[index], ir)}
	return pklineage.RuntimeFactTransition{Node: index, Witness: w}, true
}
