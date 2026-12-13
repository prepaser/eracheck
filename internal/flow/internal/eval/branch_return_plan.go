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

func evaluateBranchReturnCall(p *flowcall.BranchPlan, call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if p == nil || call.arena == nil || len(call.args) > len(p.Parameters) {
		return flowvalue.Unknown(), false
	}
	actuals := make([]flowvalue.Value, len(p.Parameters))
	for index := len(call.args); index < len(actuals); index++ {
		if index == p.RefIndex || index >= len(p.Defaults) || !p.Defaults[index].IsConstant() || p.Defaults[index].Kind != flowvalue.IntervalValue {
			return flowvalue.Unknown(), false
		}
		actuals[index] = p.Defaults[index]
	}
	initial := flowvalue.Env{}
	reader := branchRefStateReader{values: initial, source: state.Reader}
	for index, id := range call.args {
		if index == p.RefIndex {
			node := call.arena.NodeAt(id)
			if node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count != 0) {
				return flowvalue.Unknown(), false
			}
			policy := call.arena.ArenaPolicy()
			actual := flowir.StateName(policy, pkpolicy.NameVariables, call.arena.SymbolValue(node.Symbol()))
			formal := flowir.StateName(policy, pkpolicy.NameVariables, p.Parameters[index])
			if colon := strings.IndexByte(formal, ':'); colon >= 0 {
				formal = formal[:colon]
			}
			if state.Reader == nil {
				return flowvalue.Unknown(), false
			}
			reader.actual = flowvalue.AbstractArrayPrefix + actual + ":"
			reader.formal = flowvalue.AbstractArrayPrefix + formal + ":"
			continue
		}
		value := EvalAbstractStateID(call.arena, id, state)
		if !value.IsConstant() {
			return flowvalue.Unknown(), false
		}
		actuals[index] = value
	}
	return evaluateBranchReturnWithInitial(p, actuals, initial, reader)
}

func evaluateBranchReturnWithInitial(p *flowcall.BranchPlan, actuals []flowvalue.Value, initial flowvalue.Env, reader flowstate.Reader) (flowvalue.Value, bool) {
	if p == nil || len(actuals) != len(p.Parameters) {
		return flowvalue.Unknown(), false
	}
	for index, value := range actuals {
		if index == p.RefIndex {
			continue
		}
		if !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
			return flowvalue.Unknown(), false
		}
		name := flowir.StateName(p.NamePolicy, pkpolicy.NameVariables, p.Parameters[index])
		initial[name] = value
		if suffix := strings.IndexByte(name, ':'); suffix >= 0 {
			initial["$ARRAY:"+name] = value
			if suffix == len(name)-2 && strings.HasSuffix(name, ":0") {
				initial[name[:suffix]] = value
			}
		}
	}
	// This plan admits no writes or loops; exact arguments select one path.
	for at, steps := 0, 0; at >= 0 && at < len(p.Flow.Nodes) && steps < len(p.Flow.Nodes); steps++ {
		node := p.Flow.Nodes[at]
		if node.Source < 0 || int(node.Source) >= p.Source.LineCount() || at >= len(p.Flow.Edges) {
			return flowvalue.Unknown(), false
		}
		ir := p.Source.Line(int(node.Source))
		edges := p.Flow.Edges[at]
		switch ir.Statement().Command {
		case "RETURNF", "IF", "ELSEIF":
			operand := ir.CachedExpression()
			value := EvalAbstractReaderID(operand.Arena, operand.Expression, reader)
			if !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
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
