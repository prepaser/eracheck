package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
)

func ReplaceConstructionMutations(ir flowir.Statement, state flowstate.Reader, runtime *flowcertificate.SourceAuthorities) ([]flowir.OperandIR, bool) {
	if runtime == nil {
		return nil, false
	}
	var modes []flowir.OperandIR
	if flowir.Key(ir.Statement().Command) == "REPLACE" {
		if ir.CachedOperands().Len() != 4 {
			return nil, false
		}
		mode, _ := ir.CachedOperands().At(3)
		modes = append(modes, mode)
	} else {
		var operands []flowir.OperandIR
		if assignment, ok := ir.CachedAssignment(); ok {
			operands = []flowir.OperandIR{assignment.Value}
		} else if flowir.PrintStringExpressionCommand(ir.Statement().Command) || flowir.PrintValueCommand(ir.Statement().Command) {
			cached := ir.CachedOperands()
			if evaluated, parsed := ir.CachedEvaluatedOperands(); parsed && evaluated.Len() > 0 {
				cached = evaluated
			}
			operands = cached.Slice()
			if len(operands) == 0 {
				arena := flowir.NewExprArena()
				arena.NamePolicy = ir.NamePolicy()
				operands = []flowir.OperandIR{flowir.NewOperandIRIn(arena, ir.Statement().Operands)}
			}
		} else {
			return nil, false
		}
		for _, operand := range operands {
			if !collectReplaceConstruction(operand, state, &modes) {
				return nil, false
			}
		}
	}
	if len(modes) == 0 || ResourceContractEngine(state) == "emuera-1824" ||
		!BuiltinAvailableInState("REPLACE", state) || flowcertificate.AbstractBuiltinShadowed(state, "REPLACE") {
		return nil, false
	}
	for _, mode := range modes {
		if !mode.Parsed || !ExpressionHasStateMutation(mode.Arena, mode.Expression) || !replaceSafeMutation(mode.Arena, mode.Expression) {
			return nil, false
		}
	}
	return modes, true
}

func collectReplaceConstruction(operand flowir.OperandIR, state flowstate.Reader, modes *[]flowir.OperandIR) bool {
	node, ok := operand.Node()
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprBinary:
		if operand.Arena.SymbolValue(node.Symbol()) != "+" {
			return false
		}
		return collectReplaceConstruction(operand.Subexpression(node.Left), state, modes) &&
			collectReplaceConstruction(operand.Subexpression(node.Right), state, modes)
	case model.ExprCall:
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
		if !BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			return false
		}
		if name == "REPLACE" && node.Count == 4 {
			*modes = append(*modes, operand.Subexpression(operand.Arena.ArgumentAt(int(node.Left)+3)))
			return true
		}
		spec, known := flowir.LookupBuiltinSpec(name)
		if !known || spec.Kind&contracts.BuiltinMethod == 0 || !spec.Foldable || UniqueRestructureMethod(name) {
			return false
		}
		for _, id := range operand.Arena.ArgSpan(node.Left, node.Count) {
			if !collectReplaceConstruction(operand.Subexpression(id), state, modes) {
				return false
			}
		}
		return true
	}
	return false
}

func replaceSafeMutation(arena *flowir.Arena, id model.ExprID) bool {
	if !divisionRiskMutableOperand(arena, id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprUnary:
		return replaceSafeMutation(arena, node.Left)
	case model.ExprBinary:
		op := arena.SymbolValue(node.Symbol())
		if op == "/" || op == "%" {
			right := arena.NodeAt(node.Right)
			return right.Kind == model.ExprInteger && right.Integer() > 0 && replaceSafeMutation(arena, node.Left)
		}
		return replaceSafeMutation(arena, node.Left) && replaceSafeMutation(arena, node.Right)
	}
	return false
}
