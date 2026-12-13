package proof

import (
	"math"
	"slices"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func numericArgumentInvalid(name string, index int, values []flowvalue.Value) bool {
	var storage [3]pkexpr.Value
	if len(values) > len(storage) {
		return false
	}
	for i, value := range values {
		storage[i] = flowcertificate.KernelProofValue(value)
	}
	return pkexpr.InvalidNumericArgument(name, index, storage[:len(values)])
}

func numericGuardCall(operand flowir.OperandIR) (string, int, bool) {
	root, ok := operand.Node()
	if !ok || root.Kind != model.ExprCall {
		return "", 0, false
	}
	name := flowir.Key(operand.Arena.SymbolValue(root.Symbol()))
	switch name {
	case "SQRT", "CBRT", "LOG", "LOG10", "ABS", "EXPONENT":
		return name, 0, root.Count == 1
	case "GETBIT", "POWER":
		return name, 1, root.Count == 2
	case "BARSTR":
		return name, 1, root.Count == 3
	}
	return "", 0, false
}

func (c abstractCheckContext) arithmeticFailurePossible(node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	evaluate := func(id model.ExprID) flowvalue.Value {
		return floweval.EvalAbstractRuntimeReaderID(operand.Arena, id, state, c.runtimeProof, statement)
	}
	var possible func(model.ExprID) bool
	possible = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		current := operand.Arena.NodeAt(id)
		switch current.Kind {
		case model.ExprUnary:
			return possible(current.Left)
		case model.ExprBinary:
			op := operand.Arena.SymbolValue(current.Symbol())
			if op == "/" || op == "%" {
				right := evaluate(current.Right)
				if right.IsConstant() && right.Min == -1 {
					left := evaluate(current.Left)
					if left.IsConstant() && int64(left.Min) == math.MinInt64 {
						return true
					}
				}
			}
			return possible(current.Left) || possible(current.Right)
		case model.ExprConditional:
			return possible(current.Left) || possible(current.Right) || possible(current.Third)
		case model.ExprCall, model.ExprArray:
			args := operand.Arena.ArgSpan(current.Left, current.Count)
			if name, index, found := numericGuardCall(operand.Subexpression(id)); found {
				var values [3]flowvalue.Value
				complete := true
				for i, arg := range args {
					values[i] = evaluate(arg)
					complete = complete && values[i].Known()
				}
				if complete && (numericArgumentInvalid(name, index, values[:len(args)]) ||
					name == "BARSTR" && numericArgumentInvalid(name, 2, values[:])) {
					return true
				}
			}
			return slices.ContainsFunc(args, possible)
		}
		return false
	}
	return possible(operand.Expression)
}
