package cfg

import (
	"strconv"
	"strings"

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

// lastArrayUses is restricted to linear statements whose evaluated operands are
// explicit. Unknown commands and aliases keep the existing base-level liveness.
func lastArrayUses(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, policy pkpolicy.NamePolicy) map[int][]string {
	if len(nodes) != len(edges) || len(nodes) < 2 {
		return nil
	}
	if _, hasRef := flowvalue.AbstractLookup(initial, "$CONTEXT:HAS_REF"); hasRef {
		return nil
	}
	for name := range initial {
		if strings.HasPrefix(name, "$CONTEXT:REF:") || strings.HasPrefix(name, "$CONTEXT:REF_STRING:") {
			return nil
		}
	}
	reader := floweval.MapStateView{Values: initial, NamePolicy: policy}
	last := map[string]int{}
	bad := map[string]bool{}
	for at, node := range nodes {
		if edges[at].Len() > 1 || edges[at].Len() == 1 && edges[at].At(0) != at+1 {
			return nil
		}
		if node.Command() == "" && strings.TrimSpace(node.Text()) == "" {
			continue
		}
		ir := CfgNodeIR(node)
		if ir.UncertainOperands() || node.Guarded || node.RawStringAssignment || node.StringMayAlias {
			return nil
		}
		assignment, assigned := ir.CachedAssignment()
		if !assigned {
			if (node.Command() == "RETURNF" || node.Command() == "SKIPDISP") && !node.Expression.Parsed && !ir.CachedExpression().Parsed {
				return nil
			}
			switch node.Command() {
			case "", "RETURN", "RETURNF", "SKIPDISP", "PRINTV":
			default:
				if !flowir.IsFormCall(node.Command()) {
					return nil
				}
			}
		}
		visit := func(op flowir.OperandIR) bool {
			if !op.Parsed || op.Arena == nil {
				return strings.TrimSpace(op.Source()) == "" && (node.Command() == "RETURN" || node.Command() == "")
			}
			work := []model.ExprID{op.Expression}
			for len(work) != 0 {
				id := work[len(work)-1]
				work = work[:len(work)-1]
				if id == 0 || !op.Arena.Contains(id) {
					return false
				}
				x := op.Arena.NodeAt(id)
				switch x.Kind {
				case model.ExprArray:
					raw := op.Arena.SymbolValue(x.Symbol())
					base := flowcertificate.ScopedVariableName(reader, policy, raw)
					if base == "" || strings.Contains(base, "@") {
						return false
					}
					if _, ref := reader.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + base)); ref {
						return false
					}
					if _, yes := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy); yes {
						return false
					}
					if _, yes := flowstate.DeclaredCharacterArrayRank(reader, base); yes {
						return false
					}
					args := op.Arena.ArgSpan(x.Left, x.Count)
					if len(args) != int(x.Count) || len(args) == 0 {
						return false
					}
					var key strings.Builder
					key.Grow(len(flowvalue.AbstractArrayPrefix) + len(base) + len(args)*4)
					key.WriteString(flowvalue.AbstractArrayPrefix)
					key.WriteString(base)
					for _, arg := range args {
						if !op.Arena.Contains(arg) {
							return false
						}
						value := op.Arena.NodeAt(arg)
						if value.Kind != model.ExprInteger || value.Integer() < 0 {
							return false
						}
						key.WriteByte(':')
						key.WriteString(strconv.Itoa(value.Integer()))
					}
					last[key.String()] = at
				case model.ExprName:
					bad[flowcertificate.ScopedVariableName(reader, policy, op.Arena.SymbolValue(x.Symbol()))] = true
				case model.ExprString:
					if x.FormattedDynamic() {
						return false
					}
				case model.ExprInteger:
				case model.ExprUnary, model.ExprBinary, model.ExprConditional:
					work = appendExpressionChildren(work, op.Arena, x)
				default:
					return false
				}
			}
			return true
		}
		if !assigned && flowir.IsFormCall(node.Command()) {
			target, parts, args, ok := ir.CachedFormTarget()
			if !ok || !flowir.ValidTypedFormCall(target, node.Command()) {
				return nil
			}
			for _, part := range parts {
				if !part.Dynamic() {
					continue
				}
				operand, ok := ir.Model.Reader.Operand(part.Expression)
				if !ok || !visit(flowir.ModelOperandIR(ir.Model.Arena, operand)) {
					return nil
				}
			}
			for _, arg := range args.Slice() {
				if !visit(arg) {
					return nil
				}
				// An array actual may be passed by reference, exposing the whole array.
				if x, ok := arg.Node(); ok && x.Kind == model.ExprArray {
					bad[flowcertificate.ScopedVariableName(reader, policy, arg.Arena.SymbolValue(x.Symbol()))] = true
				}
			}
			continue
		}
		if assigned && (!visit(assignment.Target) || !visit(assignment.Value)) {
			return nil
		}
		if node.Expression.Parsed && !visit(node.Expression) {
			return nil
		}
		if expression := ir.CachedExpression(); expression.Parsed && !visit(expression) {
			return nil
		}
		if node.Scratch == nil {
			return nil
		}
		for _, op := range node.Scratch.Span(node.Evaluated, ir) {
			if !visit(op) {
				return nil
			}
		}
	}
	dead := make(map[int][]string)
	for key, at := range last {
		base, ok := livenessFactBase(policy, key)
		if ok && !bad[base] && at+1 < len(nodes) && edges[at].Len() == 1 {
			dead[at+1] = append(dead[at+1], key)
		}
	}
	return dead
}

func (l *AbstractLiveness) deadArrayFacts(node int) []string {
	return l.arrayDead[node]
}
