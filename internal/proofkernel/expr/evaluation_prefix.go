package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func certificatePrefixCompletes(c ExprCertificate, root uint32) bool {
	if c.zeroDivisionMemo != nil {
		if root > 0 && int(root) < len(c.Nodes) && c.zeroDivisionMemo.prefix[root] {
			return true
		}
		return certificatePrefixCompletesAt(c, root, c.zeroDivisionMemo.active)
	}
	return certificatePrefixCompletesAt(c, root, make([]bool, len(c.Nodes)))
}

func certificatePrefixCompletesAt(c ExprCertificate, id uint32, active []bool) (result bool) {
	if id == 0 || int(id) >= len(c.Nodes) || active[id] {
		return false
	}
	if c.zeroDivisionMemo != nil && c.zeroDivisionMemo.prefix[id] {
		return true
	}
	active[id] = true
	defer func() {
		active[id] = false
		if result && c.zeroDivisionMemo != nil {
			c.zeroDivisionMemo.prefix[id] = true
		}
	}()
	n := c.Nodes[id]
	child := func(id uint32) bool { return certificatePrefixCompletesAt(c, id, active) }
	switch n.Kind {
	case ExprInteger, ExprString, ExprFact:
		_, valid := verifyRoot(c, id)
		return valid
	case ExprUnary:
		return validZeroDivisionUnaryOperator(n.Symbol) && child(n.Left) && zeroDivisionUnaryTypeValid(c, n)
	case ExprBinary:
		if !validZeroDivisionBinaryOperator(n.Symbol) || !zeroDivisionBinaryTypesValid(c, n) {
			return false
		}
		leftKind, leftKnown := zeroDivisionActualKind(c, n.Left)
		rightKind, rightKnown := zeroDivisionActualKind(c, n.Right)
		if leftKnown && rightKnown && leftKind == StringValue && rightKind == StringValue {
			switch n.Symbol {
			case "+", "==", "!=", "<", "<=", ">", ">=":
				return child(n.Left) && child(n.Right)
			}
		}
		if n.Symbol == "*" && leftKnown && rightKnown && leftKind != rightKind {
			count := n.Left
			if leftKind == StringValue && rightKind == IntegerValue {
				count = n.Right
			} else if leftKind != IntegerValue || rightKind != StringValue {
				return false
			}
			value, valid := verifyRoot(c, count)
			return valid && value.Known() && value.Min >= 0 && value.Max < contracts.StringRepeatLimit && child(n.Left) && child(n.Right)
		}
		if !leftKnown || !rightKnown || leftKind != IntegerValue || rightKind != IntegerValue {
			return false
		}
		if contracts.BinaryFor(n.Symbol).DivisorFirst {
			if !child(n.Right) {
				return false
			}
			right, valid := verifyRoot(c, n.Right)
			if !valid || !right.Known() || right.Min <= 0 && right.Max >= 0 || !child(n.Left) {
				return false
			}
			if right.Min <= -1 && right.Max >= -1 {
				left, valid := verifyRoot(c, n.Left)
				return valid && left.Known() && left.Min > minInt()
			}
			return true
		}
		if !child(n.Left) {
			return false
		}
		left, valid := verifyRoot(c, n.Left)
		if valid && skippedBinaryRight(n.Symbol, left) {
			return true
		}
		return child(n.Right)
	case ExprConditional:
		kind, known := zeroDivisionActualKind(c, n.Left)
		if !known || kind != IntegerValue || !child(n.Left) {
			return false
		}
		condition, valid := verifyRoot(c, n.Left)
		if valid && condition.Constant() {
			if condition.Min != 0 {
				return child(n.Right)
			}
			return child(n.Third)
		}
		return child(n.Right) && child(n.Third)
	case ExprSubstitution:
		return child(n.Left)
	case ExprArray:
		args, ok := nodeArgs(c, n)
		if !ok {
			return false
		}
		if zeroDivisionKnownRANDSelector(c, n) && len(args) == 1 && child(args[0]) {
			bound, valid := verifyRoot(c, args[0])
			return valid && bound.Known() && bound.Min > 0
		}
		indexes := make([]Value, len(args))
		for index, argument := range args {
			if !child(argument) {
				return false
			}
			var valid bool
			indexes[index], valid = verifyRoot(c, argument)
			if !valid {
				return false
			}
		}
		return certificateArrayReadBound(c, n.Symbol, indexes)
	case ExprCall:
		if !validZeroDivisionCallNodeAt(c, id, n) {
			return false
		}
		if n.Provenance == BuiltinProvenance {
			return builtinCertificateCompletes(c, id, n)
		}
		if n.Provenance != SummaryProvenance || c.Summaries == nil {
			return false
		}
		bundle, ok := c.summary(n.Symbol)
		if !ok {
			return false
		}
		unconditional := bundle.CertifiesNormalCompletion(n.Symbol)
		args, ok := nodeArgs(c, n)
		if !ok || unconditional && len(args) != bundle.Parameters ||
			!unconditional && len(args) > bundle.Parameters {
			return false
		}
		actuals := make([]Value, len(args))
		for index, argument := range args {
			if index < len(bundle.RefParameters) && bundle.RefParameters[index] {
				actuals[index] = Unknown()
				continue
			}
			kind, known := zeroDivisionActualKind(c, argument)
			if !known || kind != IntegerValue || !child(argument) {
				return false
			}
			actual, valid := verifyRoot(c, argument)
			if !unconditional {
				if !valid || !actual.Constant() || actual.Kind != IntegerValue {
					return false
				}
			}
			actuals[index] = actual
		}
		if !unconditional && hasSummaryRefParameter(bundle) {
			return summaryApplicationNormalCompletion(c, id, bundle, actuals)
		}
		return unconditional || summaryApplicationNormalCompletion(c, id, bundle, actuals) || bundle.NormalCompletionFor(n.Symbol, actuals)
	default:
		return false
	}
}

func hasSummaryRefParameter(summary SummaryCall) bool {
	for _, ref := range summary.RefParameters {
		if ref {
			return true
		}
	}
	return false
}

func zeroDivisionUnaryTypeValid(c ExprCertificate, node ExprNode) bool {
	kind, known := zeroDivisionActualKind(c, node.Left)
	return known && kind == IntegerValue
}

func certificateDivisorAllowsNumerator(c ExprCertificate, node ExprNode) bool {
	if !certificatePrefixCompletes(c, node.Right) {
		return false
	}
	value, valid := verifyRoot(c, node.Right)
	return valid && value.Known() && (value.Max < 0 || value.Min > 0)
}
