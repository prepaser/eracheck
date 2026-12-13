package expr

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func ExpressionContainsStatefulCall(c ExprCertificate, id uint32) bool {
	return expressionContainsStatefulCall(c, id, map[uint32]bool{})
}

func ExpressionCallContract(c ExprCertificate, node ExprNode) (Contract, bool) {
	return expressionCallContract(c, node)
}

func ExpressionCallEvaluationArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	return expressionCallEvaluationArguments(c, node, args)
}

func ReplayBinary(c ExprCertificate, node ExprNode) (Value, bool) {
	return replayBinary(c, node, func(id uint32) (Value, bool) {
		return verifyRoot(c, id)
	})
}

func ReplayBuiltinCall(c ExprCertificate, node ExprNode, args []Value) (Value, bool) {
	return replayBuiltinCall(c, node, args, func(id uint32) (Value, bool) {
		return verifyRoot(c, id)
	})
}

func ArrayFactBindingMatches(c ExprCertificate, node ExprNode, children []uint32, values []Value) bool {
	return arrayFactBindingMatches(c, node, children, values)
}

func ReplayExistCSV(c ExprCertificate, node ExprNode, args []Value) (Value, bool) {
	return replayExistCSV(c, node, args)
}

func ValidZeroDivisionUnaryOperator(operator string) bool {
	return validZeroDivisionUnaryOperator(operator)
}
func ValidZeroDivisionBinaryOperator(operator string) bool {
	return validZeroDivisionBinaryOperator(operator)
}
func SkippedBinaryRight(symbol string, left Value) bool { return skippedBinaryRight(symbol, left) }
func EvaluatedCallArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	return evaluatedCallArguments(c, node, args)
}
func RuntimeEvaluatedBuiltinArguments(node ExprNode, args []uint32) []uint32 {
	return runtimeEvaluatedBuiltinArguments(node, args)
}
func ExpressionConditionalArguments(c ExprCertificate, node ExprNode, args []uint32, possible bool) []uint32 {
	return expressionConditionalArguments(c, node, args, possible)
}
func ResourceCallState(c ExprCertificate, node ExprNode, args []uint32) (bool, bool) {
	return resourceCallState(c, node, args)
}
func ResourceCallStateAttachedValue(c ExprCertificate, stateKey string) (Value, bool) {
	return resourceCallStateAttachedValue(c, stateKey)
}
func VerifyRoot(c ExprCertificate, root uint32) (Value, bool) {
	return verifyRoot(c, root)
}
func CertificatePrefixCompletes(c ExprCertificate, root uint32) bool {
	return certificatePrefixCompletes(c, root)
}
func JoinValues(left, right Value) Value { return join(left, right) }
func Truth(value Value) (bool, bool)     { return truth(value) }
func Boolean(value bool) int             { return boolean(value) }
func ValidZeroDivisionCallNodeAt(c ExprCertificate, id uint32, node ExprNode) bool {
	return validZeroDivisionCallNodeAt(c, id, node)
}
func ZeroDivisionActualKind(c ExprCertificate, id uint32) (ValueKind, bool) {
	return zeroDivisionActualKind(c, id)
}
func ZeroDivisionBinaryTypesValid(c ExprCertificate, node ExprNode) bool {
	return zeroDivisionBinaryTypesValid(c, node)
}
func CertificateDivisorAllowsNumerator(c ExprCertificate, node ExprNode) bool {
	return certificateDivisorAllowsNumerator(c, node)
}

func ReplayCallArgs(c ExprCertificate, node ExprNode) ([]Value, bool) {
	return replayCallArgs(c, node, func(id uint32) (Value, bool) {
		return verifyRoot(c, id)
	})
}

func ReplayFact(c ExprCertificate, node ExprNode) (Value, bool) {
	return replayFact(c, node)
}

func LiteralStringCallArgs(c ExprCertificate, node ExprNode, args []Value) bool {
	return literalStringCallArgs(c, node, args)
}

func ResourceStateFamilyPrefix(family, symbol string) bool {
	return resourceStateFamilyPrefix(family, symbol)
}

func ResourceStateResultFactKey(family string, value Value, profiles ...EngineProfile) (string, bool) {
	return resourceStateResultFactKey(family, value, profiles...)
}

func BuiltinResultUnprofiled(name string, args []Value) (Value, bool) {
	return builtinResultUnprofiled(name, args)
}

func VerifierASCII(text string) bool        { return verifierASCII(text) }
func VerifierToInt(text string) (int, bool) { return verifierToInt(text) }

func builtinResult(name string, args []Value) (Value, bool) {
	return builtinResultForProfile(EngineCommon, name, args)
}

func intBinary(operator string, left, right int) (int, bool) {
	return pkvalue.IntBinary(operator, left, right)
}

func HasLoadTimeZeroDivision(c ExprCertificate) bool { return HasLiteralZeroDivision(c) }

func SourceExpressionIdentifiers(source string) ([]string, bool) {
	arena := pksyntax.NewArena()
	root, ok := pksyntax.Parse(arena, source, pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy())
	if !ok {
		return nil, false
	}
	identifiers := make([]string, 0, 4)
	seen := make(map[string]bool)
	var visit func(pksyntax.Ref) bool
	visit = func(current pksyntax.Ref) bool {
		if !current.Valid() {
			return false
		}
		node := current.Node()
		switch current.Kind() {
		case pksyntax.Identifier:
			name := key(current.Symbol())
			if !seen[name] {
				seen[name] = true
				identifiers = append(identifiers, name)
			}
			return true
		case pksyntax.Integer, pksyntax.String:
			return true
		case pksyntax.Unary:
			return visit(current.Child(node.Left))
		case pksyntax.Binary:
			return visit(current.Child(node.Left)) && visit(current.Child(node.Right))
		case pksyntax.Conditional:
			return visit(current.Child(node.Left)) && visit(current.Child(node.Right)) && visit(current.Child(node.Third))
		default:
			return false
		}
	}
	return identifiers, visit(root)
}

func BuiltinPreconditionRelevant(name string) bool { return builtinPreconditionRelevant(name) }

func DefinitelyInvalidBuiltinCallWithState(name string, args []Value, profile EngineProfile, lookup func(string, string) (Value, bool), matrix func(int) (bool, bool), fontSizes ...int) bool {
	return definitelyInvalidBuiltinCallWithState(name, args, profile, builtinPreconditionResourceLookup(lookup), matrix, fontSizes...)
}

func ReplayUnaryValue(operator string, value Value, valid bool) (Value, bool) {
	return replayUnaryValue(operator, value, valid)
}

func ReplayBinaryValues(operator string, left Value, leftValid bool, right Value, rightValid bool) (Value, bool) {
	return replayBinaryValues(operator, left, leftValid, right, rightValid)
}
