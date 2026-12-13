package proof

import (
	"sort"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (v runtimeFactLineageVerifier) FormattedOriginNeeded(at int, fact string) bool {
	if v.lineage == nil {
		for index := 0; index < at; index++ {
			if _, reached := v.states.Reader(index); reached {
				node := v.nodes[index]
				ir := flowcfg.CfgNodeIR(node)
				if floweval.StatementHasFormattedMutation(ir) && !v.EvaluatedStatementPreserves(index, node, ir, fact) {
					return true
				}
			}
		}
		return false
	}
	if !v.lineage.formattedIndexed {
		v.lineage.formattedIndexed = true
		v.lineage.formattedTargets = make(map[string][]int)
		for index, node := range v.nodes {
			ir := flowcfg.CfgNodeIR(node)
			if !floweval.StatementHasFormattedMutation(ir) {
				continue
			}
			name, ok := v.formattedIncrementTarget(index, ir)
			if state, reached := v.states.Reader(index); reached {
				if _, hasRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
					ok = false
				}
			}
			if !ok {
				v.lineage.formattedUnknown = append(v.lineage.formattedUnknown, index)
				continue
			}
			v.lineage.formattedTargets[name] = append(v.lineage.formattedTargets[name], index)
		}
	}
	base := fact
	if arrayBase, _, array := floweval.SplitArrayFactTarget(fact); array {
		base = arrayBase
	}
	name, normalized := v.proof.NamePolicy.Normalize(pkpolicy.NameVariables, base)
	if len(v.lineage.formattedUnknown) == 0 && (normalized && len(v.lineage.formattedTargets[name]) == 0 || !normalized && len(v.lineage.formattedTargets) == 0) {
		return false
	}
	if v.lineage.formattedNeeds == nil {
		v.lineage.formattedNeeds = make(map[string][]int)
	}
	indices, cached := v.lineage.formattedNeeds[fact]
	if !cached {
		for _, index := range v.lineage.formattedUnknown {
			if _, reached := v.states.Reader(index); reached {
				node := v.nodes[index]
				if !v.EvaluatedStatementPreserves(index, node, flowcfg.CfgNodeIR(node), fact) {
					indices = append(indices, index)
				}
			}
		}
		var targets []int
		if normalized {
			targets = v.lineage.formattedTargets[name]
		} else {
			for _, targetIndices := range v.lineage.formattedTargets {
				targets = append(targets, targetIndices...)
			}
		}
		for _, index := range targets {
			if _, reached := v.states.Reader(index); reached {
				indices = append(indices, index)
			}
		}
		sort.Ints(indices)
		v.lineage.formattedNeeds[fact] = indices
	}
	return sort.SearchInts(indices, at) != 0
}

func (v runtimeFactLineageVerifier) formattedIncrementTarget(index int, ir flowir.Statement) (string, bool) {
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Value.Parsed || !assignment.Target.Parsed {
		return "", false
	}
	left, ok := assignment.Target.Node()
	if !ok || left.Kind != model.ExprName {
		return "", false
	}
	arena := assignment.Value.Arena
	call, ok := assignment.Value.Node()
	if !ok || call.Kind != model.ExprCall {
		return "", false
	}
	name := flowir.FunctionReferenceName(v.proof.NamePolicy, arena.SymbolValue(call.Symbol()))
	state, reached := v.states.Reader(index)
	if !reached || v.proof.FunctionShadowAuthority == nil || !v.proof.FunctionShadowAuthority.ValidFor(v.proof.NamePolicy) ||
		v.proof.FunctionShadowAuthority.Shadows(name, v.proof.NamePolicy) || !floweval.BuiltinAvailableInState(name, state) ||
		flowcertificate.AbstractBuiltinShadowed(state, name) {
		return "", false
	}
	argument := 0
	switch {
	case name == "STRLENS" && call.Count == 1:
	case name == "REGEXPMATCH" && call.Count == 2:
		first := arena.NodeAt(arena.ArgumentAt(int(call.Left)))
		if first.Kind != model.ExprString || first.Formatted() {
			return "", false
		}
		argument = 1
	default:
		return "", false
	}
	fragment, ok := floweval.SimpleFormattedIncrement(arena, arena.ArgumentAt(int(call.Left)+argument))
	if !ok {
		return "", false
	}
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.NamePolicy = v.proof.NamePolicy
	op := flowir.NewOperandIRIn(scratch, fragment)
	if !op.Parsed {
		return "", false
	}
	unary := scratch.NodeAt(op.Expression)
	if unary.Kind != model.ExprUnary || !floweval.IsIncrementOperator(scratch.SymbolValue(unary.Symbol())) {
		return "", false
	}
	target := scratch.NodeAt(unary.Left)
	if target.Kind != model.ExprName {
		return "", false
	}
	targetName := scratch.SymbolValue(target.Symbol())
	if strings.ContainsAny(targetName, ":@$") {
		return "", false
	}
	return v.proof.NamePolicy.Normalize(pkpolicy.NameVariables, targetName)
}
