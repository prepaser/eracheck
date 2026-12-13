package proof

import (
	"strconv"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func verifyProofCertificateLegacy(certificate flowcertificate.Certificate) (abstractValue, bool) {
	kernel := flowcertificate.KernelProofCertificate(certificate)
	value, ok := legacyReplayExpression(kernel, kernel.Root, map[uint32]pkvalue.Value{}, map[uint32]bool{})
	return flowcertificate.AbstractValueFromKernel(value), ok
}

func legacyReplayExpression(certificate pkexpr.ExprCertificate, id uint32, values map[uint32]pkvalue.Value, visiting map[uint32]bool) (pkvalue.Value, bool) {
	if id == 0 || int(id) >= len(certificate.Nodes) || visiting[id] {
		return pkvalue.Unknown(), false
	}
	if value, ok := values[id]; ok {
		return value, true
	}
	visiting[id] = true
	node := certificate.Nodes[id]
	value, ok := legacyReplayNode(certificate, node, values, visiting)
	delete(visiting, id)
	if !ok {
		return pkvalue.Unknown(), false
	}
	values[id] = value
	return value, true
}

func legacyReplayNode(certificate pkexpr.ExprCertificate, node pkexpr.ExprNode, values map[uint32]pkvalue.Value, visiting map[uint32]bool) (pkvalue.Value, bool) {
	switch node.Kind {
	case pkexpr.ExprInteger, pkexpr.ExprString, pkexpr.ExprFact, pkexpr.ExprArray:
		if !node.Value.Tracked() {
			return pkvalue.Unknown(), false
		}
		return node.Value, true
	case pkexpr.ExprUnary:
		value, ok := legacyReplayExpression(certificate, node.Left, values, visiting)
		if !ok {
			return pkvalue.Unknown(), false
		}
		return legacyUnary(node.Symbol, value)
	case pkexpr.ExprBinary:
		left, ok := legacyReplayExpression(certificate, node.Left, values, visiting)
		if !ok {
			return pkvalue.Unknown(), false
		}
		right, ok := legacyReplayExpression(certificate, node.Right, values, visiting)
		if !ok {
			right = pkvalue.Unknown()
		}
		return legacyBinary(node.Symbol, left, right)
	case pkexpr.ExprConditional:
		condition, ok := legacyReplayExpression(certificate, node.Left, values, visiting)
		if !ok {
			return pkvalue.Unknown(), false
		}
		whenTrue, trueOK := legacyReplayExpression(certificate, node.Right, values, visiting)
		whenFalse, falseOK := legacyReplayExpression(certificate, node.Third, values, visiting)
		if condition.Constant() {
			if condition.Min != 0 {
				return whenTrue, trueOK
			}
			return whenFalse, falseOK
		}
		if !trueOK || !falseOK {
			return pkvalue.Unknown(), false
		}
		joined := flowvalue.JoinValue(flowcertificate.AbstractValueFromKernel(whenTrue), flowcertificate.AbstractValueFromKernel(whenFalse))
		return flowcertificate.KernelProofValue(joined), joined.Tracked()
	case pkexpr.ExprCall:
		return legacyReplayCall(certificate, node, values, visiting)
	case pkexpr.ExprSubstitution:
		return legacyReplayExpression(certificate, node.Left, values, visiting)
	default:
		return pkvalue.Unknown(), false
	}
}

func legacyUnary(operator string, value pkvalue.Value) (pkvalue.Value, bool) {
	input := flowcertificate.AbstractValueFromKernel(value)
	if !input.Known() {
		return pkvalue.Unknown(), false
	}
	var output flowvalue.Value
	switch operator {
	case "+":
		output = input
	case "-":
		output = flowvalue.Interval(-input.Max, -input.Min)
	case "!":
		if input.IsConstant() {
			output = flowvalue.Constant(legacyBoolInt(input.Min == 0))
		} else if input.Max < 0 || input.Min > 0 {
			output = flowvalue.Constant(0)
		} else {
			return pkvalue.Unknown(), false
		}
	case "~":
		output = flowvalue.Interval(^input.Max, ^input.Min)
	default:
		return pkvalue.Unknown(), false
	}
	return flowcertificate.KernelProofValue(output), output.Tracked()
}

func legacyBoolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func legacyBinary(operator string, left, right pkvalue.Value) (pkvalue.Value, bool) {
	output := floweval.EvalAbstractBinary(operator,
		flowcertificate.AbstractValueFromKernel(left), flowcertificate.AbstractValueFromKernel(right))
	return flowcertificate.KernelProofValue(output), output.Tracked()
}

func legacyReplayCall(certificate pkexpr.ExprCertificate, node pkexpr.ExprNode, values map[uint32]pkvalue.Value, visiting map[uint32]bool) (pkvalue.Value, bool) {
	args := make([]pkvalue.Value, 0, node.Count)
	end := int(node.First) + int(node.Count)
	if node.First > uint32(len(certificate.Args)) || end > len(certificate.Args) {
		return pkvalue.Unknown(), false
	}
	for _, child := range certificate.Args[int(node.First):end] {
		value, ok := legacyReplayExpression(certificate, child, values, visiting)
		if !ok {
			return pkvalue.Unknown(), false
		}
		args = append(args, value)
	}
	switch strings.ToUpper(node.Symbol) {
	case "RAND":
		if len(args) == 1 && args[0].Constant() && args[0].Min > 0 {
			return pkvalue.Interval(0, args[0].Min-1), true
		}
	case "TOSTR":
		if len(args) == 1 && args[0].Constant() {
			return pkvalue.String(strconv.Itoa(args[0].Min)), true
		}
	}
	return pkvalue.Unknown(), false
}
