package claims

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// ArrayAggregateKind identifies the reduction performed over a contiguous
// array range.
type ArrayAggregateKind uint8

const (
	ArrayAggregateSum ArrayAggregateKind = iota + 1
	ArrayAggregateMax
	ArrayAggregateMin
)

type ArrayAggregateAxis uint8

const (
	ArrayAggregateLastAxis ArrayAggregateAxis = iota + 1
	ArrayAggregateCharacterAxis
)

// ArrayAggregateWitness binds an aggregate call to its source, declaration,
// bound certificates, and read-only element certificates. Element values are
// never accepted from caller-supplied Auth strings.
type ArrayAggregateWitness struct {
	Expression     ExprCertificate
	CallNode       uint32
	CallName       string
	Array          string
	Kind           ArrayAggregateKind
	Axis           ArrayAggregateAxis
	CharacterData  bool
	Start          int
	End            int
	StartValue     *ExprCertificate
	EndValue       *ExprCertificate
	CharacterCount *ExprCertificate
	Selectors      []ExprCertificate
	Declaration    proofsource.ArrayDeclarationWitness
	Elements       map[string]ExprCertificate
	Result         Value
}

// VerifyArrayAggregate independently verifies a reduction over [Start, End).
// Empty SUMARRAY is zero; MAXARRAY/MINARRAY require a first element, matching
// both bundled runtime implementations.
func VerifyArrayAggregate(witness ArrayAggregateWitness) (Value, bool) {
	policy := witness.Expression.NamePolicy
	if witness.CallName == "" || witness.Array == "" || witness.Start < 0 || witness.End < witness.Start ||
		witness.Kind < ArrayAggregateSum || witness.Kind > ArrayAggregateMin ||
		!CertifiesArrayAggregateDeclaration(witness.Declaration, policy) ||
		!policy.Equal(NameVariables, witness.Declaration.Name, witness.Array) ||
		!certifiesAggregateCall(witness) || !certifiesAggregateSelectors(witness) {
		return Unknown(), false
	}
	limit, ok := aggregateLimit(witness)
	if !ok || witness.End > limit || witness.End-witness.Start > maxAggregateWitnessElements {
		return Unknown(), false
	}
	selectors, ok := aggregateSelectorValues(witness)
	if !ok {
		return Unknown(), false
	}
	if witness.CharacterData {
		characterCount, valid := verifiedAggregateCharacterCount(witness)
		if !valid || !characterSelectorValid(witness, selectors, characterCount.Min) {
			return Unknown(), false
		}
	}
	if witness.Axis == ArrayAggregateCharacterAxis && witness.Start >= limit {
		return Unknown(), false
	}
	count := witness.End - witness.Start
	if len(witness.Elements) != count {
		return Unknown(), false
	}
	if count == 0 {
		if witness.Kind != ArrayAggregateSum || witness.Result != Constant(0) {
			return Unknown(), false
		}
		return Constant(0), true
	}

	values := make([]int, count)
	for i := range values {
		factName := aggregateFactName(witness.Array, witness.Axis, selectors, witness.Start+i, policy)
		certificate, ok := witness.Elements[factName]
		if !ok {
			return Unknown(), false
		}
		certificate.NamePolicy = policy
		certificate.SyntaxPolicy = witness.Expression.SyntaxPolicy
		certificate.Profile = witness.Expression.Profile
		value, ok := certifiesAggregateFact(certificate, witness.Expression.Facts, factName)
		if !ok {
			return Unknown(), false
		}
		values[i] = value.Min
	}

	result := values[0]
	switch witness.Kind {
	case ArrayAggregateSum:
		result = 0
		for _, value := range values {
			var ok bool
			result, ok = checkedAggregateAdd(result, value)
			if !ok {
				return Unknown(), false
			}
		}
	case ArrayAggregateMax:
		for _, value := range values[1:] {
			if value > result {
				result = value
			}
		}
	case ArrayAggregateMin:
		for _, value := range values[1:] {
			if value < result {
				result = value
			}
		}
	}
	if witness.Result != Constant(result) {
		return Unknown(), false
	}
	return Constant(result), true
}

func aggregateSelectorValues(witness ArrayAggregateWitness) ([]int, bool) {
	values := make([]int, len(witness.Selectors))
	for index, selector := range witness.Selectors {
		selector.Facts = witness.Expression.Facts
		selector.Summaries = witness.Expression.Summaries
		selector.NamePolicy = witness.Expression.NamePolicy
		selector.SyntaxPolicy = witness.Expression.SyntaxPolicy
		selector.Profile = witness.Expression.Profile
		value, ok := Verify(selector)
		if !ok || !value.Constant() {
			return nil, false
		}
		values[index] = value.Min
	}
	return values, true
}

func certifiesAggregateSelectors(witness ArrayAggregateWitness) bool {
	selectors, ok := aggregateSelectorValues(witness)
	if !ok {
		return false
	}
	if witness.CharacterData {
		count, valid := verifiedAggregateCharacterCount(witness)
		return valid && characterSelectorValid(witness, selectors, count.Min)
	}
	if witness.Axis != ArrayAggregateLastAxis || len(selectors) != len(witness.Declaration.Dimensions)-1 {
		return false
	}
	for axis, dimension := range witness.Declaration.Dimensions[:len(witness.Declaration.Dimensions)-1] {
		if selectors[axis] < 0 || selectors[axis] >= dimension {
			return false
		}
	}
	return true
}

func verifiedAggregateCharacterCount(witness ArrayAggregateWitness) (Value, bool) {
	if witness.CharacterCount == nil || !certifiesCharacterCount(*witness.CharacterCount, witness.Expression.Facts) {
		return Unknown(), false
	}
	certificate := *witness.CharacterCount
	certificate.Facts = witness.Expression.Facts
	certificate.Summaries = witness.Expression.Summaries
	certificate.NamePolicy = witness.Expression.NamePolicy
	certificate.SyntaxPolicy = witness.Expression.SyntaxPolicy
	certificate.Profile = witness.Expression.Profile
	value, ok := Verify(certificate)
	return value, ok && value.Constant() && value.Min >= 0
}

func characterSelectorValid(witness ArrayAggregateWitness, selectors []int, characterCount int) bool {
	if witness.Axis == ArrayAggregateLastAxis {
		if len(selectors) != len(witness.Declaration.Dimensions) {
			return false
		}
		if selectors[0] < 0 || selectors[0] >= characterCount {
			return false
		}
		for axis, dimension := range witness.Declaration.Dimensions[:len(witness.Declaration.Dimensions)-1] {
			if selectors[axis+1] < 0 || selectors[axis+1] >= dimension {
				return false
			}
		}
		return true
	}
	if len(selectors) != len(witness.Declaration.Dimensions)+1 || selectors[0] < 0 || selectors[0] >= characterCount {
		return false
	}
	for axis, dimension := range witness.Declaration.Dimensions {
		if selectors[axis+1] < 0 || selectors[axis+1] >= dimension {
			return false
		}
	}
	return true
}

func CertifiesArrayAggregateDeclaration(declaration proofsource.ArrayDeclarationWitness, policies ...NamePolicy) bool {
	return proofsource.CertifiesArrayAggregateDeclaration(declaration, policies...)
}

func aggregateLimit(witness ArrayAggregateWitness) (int, bool) {
	if witness.Axis == ArrayAggregateCharacterAxis {
		if witness.CharacterCount == nil {
			return 0, false
		}
		value, ok := verifiedAggregateCharacterCount(witness)
		return value.Min, ok
	}
	if witness.Axis != ArrayAggregateLastAxis || len(witness.Declaration.Dimensions) == 0 {
		return 0, false
	}
	return witness.Declaration.Dimensions[len(witness.Declaration.Dimensions)-1], true
}

func certifiesCharacterCount(certificate ExprCertificate, facts FactReader) bool {
	if certificate.Root == 0 || int(certificate.Root) >= len(certificate.Nodes) {
		return false
	}
	node := certificate.Nodes[certificate.Root]
	if node.Kind != ExprFact || key(node.Symbol) != "CHARANUM" || node.Provenance != MutableFactProvenance {
		return false
	}
	certificate.Facts = facts
	certificate.Summaries = nil
	value, ok := Verify(certificate)
	return ok && value.Constant() && value.Min >= 0
}

const maxAggregateWitnessElements = 1 << 20

func certifiesAggregateCall(witness ArrayAggregateWitness) bool {
	policy := witness.Expression.NamePolicy
	callKind, callAxis, ok := aggregateOperation(witness.CallName)
	if !ok || callKind != witness.Kind || callAxis != witness.Axis || witness.CallNode == 0 ||
		witness.Expression.Root != witness.CallNode || witness.Expression.Root == 0 ||
		int(witness.Expression.Root) >= len(witness.Expression.Nodes) {
		return false
	}
	root := witness.Expression.Nodes[witness.Expression.Root]
	children, ok := nodeArgs(witness.Expression, root)
	if !ok || root.Kind != ExprCall || len(children) == 0 || children[0] == 0 || int(children[0]) >= len(witness.Expression.Nodes) ||
		root.Provenance != BuiltinProvenance || !policy.Equal(NameFunctions, root.Symbol, witness.CallName) {
		return false
	}
	arrayNode := witness.Expression.Nodes[children[0]]
	if (arrayNode.Kind != ExprFact && arrayNode.Kind != ExprArray) || !policy.Equal(NameVariables, arrayNode.Symbol, witness.Array) {
		return false
	}
	if witness.Expression.Source == "" || !VerifySourceExpression(witness.Expression.Source, witness.Expression) {
		return false
	}
	if !validateArrayAggregateSource(witness.Expression.Source, policy, witness.Expression.SyntaxPolicy, witness.CallName, witness.Array, len(witness.Selectors), len(witness.Declaration.Dimensions), witness.Axis == ArrayAggregateCharacterAxis, witness.CharacterData, uint8(witness.Kind)) {
		return false
	}
	return func() bool {
		for index, selector := range witness.Selectors {
			if selector.Root == 0 || !certifiesAggregateSelectorSource(witness.Expression, children[0], index, selector) {
				return false
			}
		}
		if witness.Axis == ArrayAggregateLastAxis {
			if witness.CharacterData {
				if len(witness.Selectors) != len(witness.Declaration.Dimensions) {
					return false
				}
			} else if len(witness.Selectors) != len(witness.Declaration.Dimensions)-1 {
				return false
			}
			if witness.Kind != ArrayAggregateSum && len(witness.Declaration.Dimensions) != 1 {
				return false
			}
		} else {
			if !witness.CharacterData || len(witness.Declaration.Dimensions) == 0 ||
				len(witness.Selectors) != len(witness.Declaration.Dimensions)+1 {
				return false
			}
			if len(witness.Declaration.Dimensions) != 1 {
				return false
			}
		}
		if len(children) >= 2 {
			if witness.StartValue == nil || !certifiesAggregateBound(witness.Expression, witness.CallName, 1, *witness.StartValue, witness.Start) {
				return false
			}
		} else if witness.Start != 0 {
			return false
		}
		if len(children) >= 3 {
			return witness.EndValue != nil && certifiesAggregateBound(witness.Expression, witness.CallName, 2, *witness.EndValue, witness.End)
		}
		limit, ok := aggregateLimit(witness)
		return ok && witness.End == limit
	}()
}

func certifiesAggregateSelectorSource(expression ExprCertificate, arrayNode uint32, index int, selector ExprCertificate) bool {
	if int(arrayNode) >= len(expression.Nodes) || index < 0 {
		return false
	}
	array := expression.Nodes[arrayNode]
	if array.Kind != ExprArray || index >= int(array.Count) || int(array.First)+int(array.Count) > len(expression.Args) {
		return false
	}
	child := expression.Args[array.First+uint32(index)]
	return certifiesAggregateBoundCertificate(expression, child, selector)
}

func certifiesAggregateBoundCertificate(expression ExprCertificate, child uint32, selector ExprCertificate) bool {
	if selector.Root == 0 ||
		int(selector.Root) >= len(selector.Nodes) {
		return false
	}
	selector.NamePolicy = expression.NamePolicy
	selector.SyntaxPolicy = expression.SyntaxPolicy
	selector.Profile = expression.Profile
	selectorValue, ok := Verify(selector)
	if !ok || !selectorValue.Constant() {
		return false
	}
	return sameCertificateExpressionAcross(expression, child, selector, selector.Root)
}

func aggregateOperation(name string) (ArrayAggregateKind, ArrayAggregateAxis, bool) {
	switch key(name) {
	case "SUMARRAY":
		return ArrayAggregateSum, ArrayAggregateLastAxis, true
	case "MAXARRAY":
		return ArrayAggregateMax, ArrayAggregateLastAxis, true
	case "MINARRAY":
		return ArrayAggregateMin, ArrayAggregateLastAxis, true
	case "SUMCARRAY":
		return ArrayAggregateSum, ArrayAggregateCharacterAxis, true
	case "MAXCARRAY":
		return ArrayAggregateMax, ArrayAggregateCharacterAxis, true
	case "MINCARRAY":
		return ArrayAggregateMin, ArrayAggregateCharacterAxis, true
	default:
		return 0, 0, false
	}
}

func aggregateFactName(array string, axis ArrayAggregateAxis, coordinates []int, index int, policies ...NamePolicy) string {
	if axis == ArrayAggregateCharacterAxis {
		coordinates = coordinates[1:]
		coordinates = append([]int{index}, coordinates...)
	} else {
		coordinates = append(coordinates, index)
	}
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	array, ok := policy.Normalize(NameVariables, array)
	if !ok || array == "" {
		return ""
	}
	name := "$ARRAY:" + array
	for _, coordinate := range coordinates {
		name += ":" + strconv.Itoa(coordinate)
	}
	return name
}

func certifiesAggregateBound(expression ExprCertificate, name string, index int, bound ExprCertificate, expected int) bool {
	bound.Facts = expression.Facts
	bound.Summaries = expression.Summaries
	bound.NamePolicy = expression.NamePolicy
	bound.SyntaxPolicy = expression.SyntaxPolicy
	bound.Profile = expression.Profile
	value, ok := Verify(bound)
	if !ok || value != Constant(expected) || expression.Source == "" || name == "" || index < 0 ||
		!VerifySourceExpression(expression.Source, expression) {
		return false
	}
	root := expression.Nodes[expression.Root]
	arguments, ok := nodeArgs(expression, root)
	return ok && root.Kind == ExprCall && expression.NamePolicy.Equal(NameFunctions, root.Symbol, name) && index < len(arguments) &&
		sameCertificateExpressionAcross(expression, arguments[index], bound, bound.Root)
}

func certifiesAggregateFact(certificate ExprCertificate, facts FactReader, expected string) (Value, bool) {
	if certificate.Root == 0 || int(certificate.Root) >= len(certificate.Nodes) {
		return Unknown(), false
	}
	node := certificate.Nodes[certificate.Root]
	if node.Kind != ExprFact || node.Provenance != MutableFactProvenance || strings.TrimSpace(node.Symbol) != expected || !node.Present {
		return Unknown(), false
	}
	certificate.Facts = facts
	value, ok := Verify(certificate)
	return value, ok && value.Constant()
}

func checkedAggregateAdd(left, right int) (int, bool) {
	if right > 0 && left > int(^uint(0)>>1)-right ||
		right < 0 && left < -int(^uint(0)>>1)-1-right {
		return 0, false
	}
	return left + right, true
}

func validateArrayAggregateSource(source string, names NamePolicy, syntaxPolicy SyntaxPolicy, callName, array string, selectorCount, dimensionCount int, characterAxis, characterData bool, kind uint8) bool {
	return withSourceExpressionNamePolicy(source, names, syntaxPolicy, func(expression syntax.Ref) bool {
		node := expression.Node()
		if node.Kind != syntax.Call || !names.Equal(NameFunctions, expression.Symbol(), callName) || node.Count < 1 || node.Count > 3 {
			return false
		}
		arrayRef := expression.Arg(0)
		arrayNode := arrayRef.Node()
		if (arrayNode.Kind != syntax.Identifier && arrayNode.Kind != syntax.Array) || !names.Equal(NameVariables, arrayRef.Symbol(), array) || int(arrayNode.Count) != selectorCount {
			return false
		}
		if characterAxis {
			if !characterData || dimensionCount == 0 || selectorCount != dimensionCount+1 {
				return false
			}
		} else {
			if characterData {
				if selectorCount != dimensionCount {
					return false
				}
			} else if selectorCount != dimensionCount-1 {
				return false
			}
			if kind != 1 && dimensionCount != 1 {
				return false
			}
		}
		return !characterAxis || kind != 1 || dimensionCount == 1
	})
}
