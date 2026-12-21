package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func BranchRefSlotFlow(arena *flowir.Arena, id model.ExprID, f flowir.Function) (int, string, bool) {
	if arena == nil || !arena.Contains(id) {
		return -1, "", false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprArray || node.Count == 0 || int(node.Count) > 2 {
		return -1, "", false
	}
	policy := arena.ArenaPolicy()
	base := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
	var suffix strings.Builder
	dynamic := false
	for offset := range int(node.Count) {
		index := arena.NodeAt(arena.ArgumentAt(int(node.Left) + offset))
		if index.Kind == model.ExprInteger {
			if index.Integer() < 0 {
				return -1, "", false
			}
			suffix.WriteByte(':')
			suffix.WriteString(strconv.Itoa(index.Integer()))
			continue
		}
		if slot, _, ok := flowcertificate.RefFormalCoordinate(arena, arena.ArgumentAt(int(node.Left)+offset), f.ParamTargets); !ok || slot >= len(f.ParamRefs) || f.ParamRefs[slot] {
			return -1, "", false
		}
		dynamic = true
	}
	for index, ref := range f.ParamRefs {
		if !ref || index >= len(f.ParamTargets) {
			continue
		}
		formal := flowir.StateName(policy, pkpolicy.NameVariables, f.ParamTargets[index])
		if colon := strings.IndexByte(formal, ':'); colon >= 0 {
			formal = formal[:colon]
		}
		if formal == base && index < len(f.ParamDims) && len(f.ParamDims[index]) == int(node.Count) {
			if dynamic {
				return index, ":", true
			}
			return index, suffix.String(), true
		}
	}
	return -1, "", false
}

func evaluateBranchReturnCall(p *flowcall.BranchPlan, call abstractCallIR, state Context) (flowvalue.Value, []pkvalue.Value, bool) {
	if call.arena == nil || len(call.args) > len(p.Parameters) {
		return flowvalue.Unknown(), nil, false
	}
	for index := len(call.args); index < len(p.Parameters); index++ {
		if index == p.RefIndex || index >= len(p.Defaults) || !p.Defaults[index].IsConstant() {
			return flowvalue.Unknown(), nil, false
		}
	}
	reader := branchRefStateReader{values: flowvalue.Env{}, source: state.Reader}
	// Pass only supplied arguments. The kernel binds omitted defaults from the source header.
	actuals := make([]pkvalue.Value, len(call.args))
	var dependencies string
	for index, target := range p.Parameters {
		name := flowir.StateName(p.NamePolicy, pkpolicy.NameVariables, target)
		if index == p.RefIndex {
			id := call.args[index]
			if !call.arena.Contains(id) {
				return flowvalue.Unknown(), nil, false
			}
			node := call.arena.NodeAt(id)
			if node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count != 0) {
				return flowvalue.Unknown(), nil, false
			}
			actual := flowir.StateName(call.arena.ArenaPolicy(), pkpolicy.NameVariables, call.arena.SymbolValue(node.Symbol()))
			formal, _, _ := strings.Cut(name, ":")
			reader.actual = flowvalue.AbstractArrayPrefix + actual + ":"
			reader.formal = flowvalue.AbstractArrayPrefix + formal + ":"
			continue
		}
		var value flowvalue.Value
		if index < len(call.args) {
			value = call.ArgumentState(index, state)
			if !value.IsConstant() {
				return flowvalue.Unknown(), nil, false
			}
			actuals[index] = flowcertificate.KernelProofValue(value)
			dependencies = flowvalue.MergeDependencies(dependencies, value.Dependencies)
		} else {
			value = p.Defaults[index]
		}
		reader.values[name] = value
		if suffix := strings.IndexByte(name, ':'); suffix >= 0 {
			reader.values[flowvalue.AbstractArrayPrefix+name] = value
			if suffix == len(name)-2 && strings.HasSuffix(name, ":0") {
				reader.values[name[:suffix]] = value
			}
		}
	}
	value, ok := evaluateBranchReturn(p, reader)
	value.Dependencies = flowvalue.MergeDependencies(value.Dependencies, dependencies)
	return value, actuals, ok
}

func evaluateBranchReturn(p *flowcall.BranchPlan, reader flowstate.Reader) (flowvalue.Value, bool) {
	// This plan admits no writes or loops; exact arguments select one path.
	for at, steps := 0, 0; at >= 0 && at < len(p.Flow.Nodes) && steps < len(p.Flow.Nodes); steps++ {
		node := p.Flow.Nodes[at]
		if node.Source < 0 || int(node.Source) >= p.Source.LineCount() || at >= len(p.Flow.Edges) {
			return flowvalue.Unknown(), false
		}
		ir := p.Source.Line(int(node.Source))
		edges := p.Flow.Edges[at]
		switch ir.Statement().Command {
		case "RETURNF", "IF", "ELSEIF", "SIF":
			operand := ir.CachedExpression()
			value := EvalAbstractReaderID(operand.Arena, operand.Expression, reader)
			if !value.IsConstant() {
				return flowvalue.Unknown(), false
			}
			if ir.Statement().Command == "RETURNF" {
				return value, true
			}
			next := -1
			for edge := 0; edge < edges.Len(); edge++ {
				if target := edges.At(edge); (target == at+1) == (value.Min != 0) {
					next = target
				}
			}
			at = next
		default:
			if edges.Len() != 1 {
				return flowvalue.Unknown(), false
			}
			at = edges.At(0)
		}
	}
	return flowvalue.Unknown(), false
}
