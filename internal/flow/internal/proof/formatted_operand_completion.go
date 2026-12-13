package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
)

type formattedOperandCompletionKey struct {
	at        int
	statement model.StatementID
	source    formattedCompletionKey
}

func (c abstractCheckContext) formattedPrintOperandCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !formattedWrapperCompletes(operand) || !c.formattedOperandConstructs(node, operand, state) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	source, _, found := c.formattedPaddingExpression(at, node, operand, state, ir.NamePolicy(), 0)
	if !found {
		return false
	}
	sequential, cacheable := state.(*sequentialDiagnosticState)
	var key formattedOperandCompletionKey
	if cacheable {
		key = formattedOperandCompletionKey{at: at, statement: model.StatementID(ir.Index()), source: completionKey(source)}
		if _, ok := sequential.formattedCompleted[key]; ok {
			return true
		}
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	_, selection, ok := c.formattedRuntimeBodySelection(at, node, state, source, arena)
	if !ok {
		return false
	}
	complete := selection.complete && selection.reliable
	if complete && cacheable && !selection.hadEffect {
		if sequential.formattedCompleted == nil {
			sequential.formattedCompleted = make(map[formattedOperandCompletionKey]struct{})
		}
		sequential.formattedCompleted[key] = struct{}{}
	}
	return complete
}

func (c abstractCheckContext) advanceFormattedPrintOperand(at int, node flowcfg.Node, operand flowir.OperandIR, state *sequentialDiagnosticState) bool {
	if state == nil || !strings.Contains(strings.ToUpper(operand.Source()), "STRFORM") || !formattedWrapperCompletes(operand) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	source, _, ok := c.formattedPaddingExpression(at, node, operand, state, ir.NamePolicy(), 0)
	if !ok || !c.formattedOperandConstructs(node, operand, state) {
		return false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	_, selection, ok := c.formattedRuntimeBodySelection(at, node, state, source, arena)
	if !ok || !selection.complete || !selection.reliable || !selection.hadEffect || selection.final == nil {
		return false
	}
	state.Reader = selection.final.Reader
	state.editor = selection.final.editor
	state.mutated = true
	state.changed()
	return true
}

func (c abstractCheckContext) formattedOperandConstructs(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed {
		return false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	root := flowir.NewOperandIRIn(arena, operand.Source())
	if !root.Parsed {
		return false
	}
	stack := []model.ExprID{root.Expression}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !arena.Contains(id) {
			return false
		}
		current := arena.NodeAt(id)
		switch current.Kind {
		case model.ExprUnary:
			stack = append(stack, current.Left)
		case model.ExprBinary:
			if arena.SymbolValue(current.Symbol()) == "+" {
				left, leftKnown := c.formattedOperandStringType(root.Subexpression(current.Left), state, 0, node)
				right, rightKnown := c.formattedOperandStringType(root.Subexpression(current.Right), state, 0, node)
				if leftKnown && rightKnown && left != right {
					return false
				}
			}
			stack = append(stack, current.Left, current.Right)
		case model.ExprConditional:
			stack = append(stack, current.Left, current.Right, current.Third)
		case model.ExprCall, model.ExprArray:
			stack = append(stack, arena.ArgSpan(current.Left, current.Count)...)
		case model.ExprString:
			if !current.FormattedDynamic() || current.FormattedSource() == 0 {
				continue
			}
			source := arena.SymbolValue(current.FormattedSource())
			body := model.ParseFormattedBody(source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
			if body.Invalid || !body.Complete && !strings.Contains(source, `\@`) {
				return false
			}
			for _, part := range body.Parts {
				for index, expression := range []string{part.Value, part.Width} {
					if expression == "" {
						continue
					}
					fragment := flowir.NewOperandIRIn(arena, expression)
					if !fragment.Parsed || floweval.LoadTimeKnownNonDivisionFailure(arena, fragment.Expression, state) {
						return false
					}
					isString, known := c.formattedOperandStringType(fragment, state, 0, node)
					if known && isString != (index == 0 && !part.Numeric) {
						return false
					}
					stack = append(stack, fragment.Expression)
				}
			}
		}
	}
	return true
}
