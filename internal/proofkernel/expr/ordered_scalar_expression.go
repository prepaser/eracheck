package expr

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type OrderedFailureKind uint8

const (
	OrderedNoFailure OrderedFailureKind = iota
	OrderedZeroDivisor
	OrderedNumericDomain
	OrderedDivisionOverflow
	OrderedArrayBounds
	OrderedBitRange
)

type OrderedRuntimeFailure struct {
	Kind     OrderedFailureKind
	Operand  int
	Node     uint32
	Builtin  string
	Argument int
	Array    string
	Index    int
	Limit    int
}

type Completion uint8

const (
	CompletionUnknown Completion = iota
	CompletionNormal
	CompletionFailed
	CompletionNoReturn
)

type OrderedOutcome struct {
	Completion Completion
	Value      Value
	Writes     map[string]Value
	Failure    OrderedRuntimeFailure
}

// ReplayOrderedNumericExpression binds ordered scalar effects and reached numeric failures to source.
func ReplayOrderedNumericExpression(c ExprCertificate, initialWrites map[string]Value) (Value, map[string]Value, bool, OrderedRuntimeFailure) {
	if !orderedNumericConstructionValid(c) {
		return Unknown(), nil, false, OrderedRuntimeFailure{}
	}
	value, writes, complete, failure := replayOrderedNumericExpression(c, initialWrites)
	if !complete || value.Kind != IntegerValue || !value.Constant() {
		return Unknown(), nil, false, failure
	}
	return value, writes, true, failure
}

// ReplayOrderedNumericSequence checks construction before evaluating any operand.
func ReplayOrderedNumericSequence(operands []ExprCertificate) OrderedOutcome {
	for _, operand := range operands {
		if !orderedNumericConstructionValid(operand) {
			return OrderedOutcome{}
		}
	}
	var writes map[string]Value
	for i, operand := range operands {
		var complete bool
		var failure OrderedRuntimeFailure
		priorWrites := writes
		var value Value
		value, writes, complete, failure = replayOrderedNumericExpression(operand, writes)
		if !complete {
			if failure.Kind == OrderedNoFailure &&
				!ExpressionContainsStatefulCall(operand, operand.Root) && orderedPrefixIndependentOfWrites(operand, priorWrites) &&
				CertificatePrefixCompletes(operand, operand.Root) {
				writes = priorWrites
				continue
			}
			if failure.Kind != OrderedNoFailure {
				failure.Operand = i
				return OrderedOutcome{Completion: CompletionFailed, Writes: writes, Failure: failure}
			}
			return OrderedOutcome{Completion: CompletionUnknown, Writes: priorWrites}
		}
		if i+1 == len(operands) {
			return OrderedOutcome{Completion: CompletionNormal, Value: value, Writes: writes}
		}
	}
	return OrderedOutcome{Completion: CompletionNormal, Value: Unknown(), Writes: writes}
}

// ReplayOrderedBitOperands authenticates each evaluated bit argument in order.
func ReplayOrderedBitOperands(operands []ExprCertificate, target, command string) OrderedOutcome {
	var targetValue Value
	targetKnown := false
	for _, operand := range operands {
		if !orderedNumericConstructionValid(operand) {
			return OrderedOutcome{}
		}
		for _, node := range operand.Nodes {
			if node.Kind == ExprArray && operand.NamePolicy.Equal(NameVariables, node.Symbol, target) {
				return OrderedOutcome{}
			}
			if node.Kind == ExprFact && operand.NamePolicy.Equal(NameVariables, node.Symbol, target) {
				value, valid := replayFact(operand, node)
				if !valid || !authenticatedScalarMutation(operand, node, false) || value.Kind != IntegerValue || !value.Constant() || targetKnown && targetValue != value {
					return OrderedOutcome{}
				}
				targetValue, targetKnown = value, true
			}
		}
	}
	var writes map[string]Value
	bitsWritten := false
	result := func(completion Completion, failure OrderedRuntimeFailure) OrderedOutcome {
		if bitsWritten && !targetKnown {
			if writes == nil {
				writes = make(map[string]Value)
			}
			writes[target] = Unknown()
		}
		return OrderedOutcome{Completion: completion, Value: Unknown(), Writes: writes, Failure: failure}
	}
	steps, _ := contracts.OperandSteps(contracts.OpBits, len(operands)+1, false)
	var value Value
	var operand ExprCertificate
	for _, step := range steps {
		if step.Role == contracts.OperandRead {
			continue
		}
		if step.Role == contracts.OperandValue {
			index := step.Index - 1
			operand = operands[index]
			nextValue, next, complete, failure := replayOrderedNumericExpression(operand, writes)
			if failure.Kind != OrderedNoFailure {
				failure.Operand = index
				writes = next
				return result(CompletionFailed, failure)
			}
			if !complete || nextValue.Kind != IntegerValue || !nextValue.Constant() {
				return result(CompletionUnknown, OrderedRuntimeFailure{})
			}
			if nextValue.Min < 0 || nextValue.Min > 63 {
				writes = next
				return result(CompletionFailed, OrderedRuntimeFailure{Kind: OrderedBitRange, Operand: index, Index: nextValue.Min})
			}
			value, writes = nextValue, next
			continue
		}
		bitsWritten = true
		if targetKnown {
			targetKey := target
			for name, written := range writes {
				if operand.NamePolicy.Equal(NameVariables, name, target) {
					targetValue = written
					targetKey = name
				}
			}
			bits, ok := contracts.UpdateBit(command, targetValue.Min, value.Min)
			if !ok {
				return OrderedOutcome{}
			}
			targetValue = Constant(bits)
			if writes == nil {
				writes = make(map[string]Value)
			}
			writes[targetKey] = targetValue
		}
	}
	return result(CompletionNormal, OrderedRuntimeFailure{})
}

func orderedPrefixIndependentOfWrites(c ExprCertificate, writes map[string]Value) bool {
	if len(writes) == 0 {
		return true
	}
	names := make(map[string]bool, len(writes))
	for name := range writes {
		canonical, ok := c.NamePolicy.Normalize(NameVariables, name)
		if !ok || canonical == "" {
			return false
		}
		names[canonical] = true
	}
	visiting := make([]bool, len(c.Nodes))
	var independent func(uint32) bool
	independent = func(id uint32) bool {
		if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
			return false
		}
		visiting[id] = true
		defer func() { visiting[id] = false }()
		node := c.Nodes[id]
		switch node.Kind {
		case ExprInteger, ExprString:
			return true
		case ExprFact:
			if strings.ContainsAny(node.Symbol, "@:") {
				return false
			}
			name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
			return known && name != "" && !names[name]
		case ExprUnary, ExprSubstitution:
			return independent(node.Left)
		case ExprBinary:
			return independent(node.Left) && independent(node.Right)
		case ExprConditional:
			return independent(node.Left) && independent(node.Right) && independent(node.Third)
		case ExprArray:
			if strings.ContainsAny(node.Symbol, "@:") {
				return false
			}
			name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
			if !known || name == "" || names[name] {
				return false
			}
			children, ok := nodeArgs(c, node)
			if !ok {
				return false
			}
			for _, child := range children {
				if !independent(child) {
					return false
				}
			}
			return true
		case ExprCall:
			if key(node.Symbol) != "RAND" || node.Provenance != BuiltinProvenance || certificateSummaryCapability(c, node.Symbol) || !validZeroDivisionCallNodeAt(c, id, node) {
				return false
			}
			children, ok := nodeArgs(c, node)
			if !ok {
				return false
			}
			for _, child := range children {
				if !independent(child) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return independent(c.Root)
}

func orderedNumericConstructionValid(c ExprCertificate) bool {
	return CertifiesExpressionConstruction(c) && (c.SourceRoot == 0 || orderedExpressionContains(c, c.SourceRoot, c.Root, make([]bool, len(c.Nodes))))
}

func replayOrderedNumericExpression(c ExprCertificate, initialWrites map[string]Value) (Value, map[string]Value, bool, OrderedRuntimeFailure) {
	type update struct {
		symbol string
		value  Value
	}
	writes := make(map[string]update)
	for symbol, value := range initialWrites {
		name, known := orderedScalarName(c, symbol)
		if !known || value.Kind != IntegerValue || !value.Constant() {
			return Unknown(), nil, false, OrderedRuntimeFailure{}
		}
		if _, found := writes[name]; found {
			return Unknown(), nil, false, OrderedRuntimeFailure{}
		}
		writes[name] = update{symbol: symbol, value: value}
	}
	visiting := make([]bool, len(c.Nodes))
	budget, mutations := 65536, 0
	var failure OrderedRuntimeFailure
	var replay func(uint32) (Value, bool)
	replay = func(id uint32) (Value, bool) {
		if id == 0 || int(id) >= len(c.Nodes) || visiting[id] || budget == 0 {
			return Unknown(), false
		}
		budget--
		visiting[id] = true
		defer func() { visiting[id] = false }()
		node := c.Nodes[id]
		switch node.Kind {
		case ExprString:
			return node.Value, node.Provenance == LiteralProvenance && node.Value == String(node.Symbol)
		case ExprInteger:
			return node.Value, node.Provenance == LiteralProvenance && node.Value.Kind == IntegerValue && node.Value.Constant()
		case ExprFact:
			if node.Provenance != MutableFactProvenance || !authenticatedScalarMutation(c, node, false) {
				return Unknown(), false
			}
			name, known := orderedScalarName(c, node.Symbol)
			if !known {
				return Unknown(), false
			}
			initial, valid := replayFact(c, node)
			if !valid || initial.Kind != IntegerValue || !initial.Constant() {
				return Unknown(), false
			}
			if previous, found := writes[name]; found {
				return previous.value, true
			}
			return initial, true
		case ExprArray:
			if target, fact, valid := orderedSystemZeroSlot(c, node); valid {
				name, known := orderedScalarName(c, target.Symbol)
				if !known {
					return Unknown(), false
				}
				initial, valid := replayFact(c, fact)
				if !valid || initial.Kind != IntegerValue || !initial.Constant() {
					return Unknown(), false
				}
				if previous, found := writes[name]; found {
					return previous.value, true
				}
				return initial, true
			}
			if c.ArrayDeclarations == nil {
				return Unknown(), false
			}
			declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(node.Symbol)
			if !ok || !arrayDeclarationProofMatches(c, node.Symbol, declaration) || declaration.CharacterData || declaration.StringType ||
				!c.NamePolicy.Equal(NameVariables, declaration.Name, node.Symbol) || len(declaration.Dimensions) == 0 {
				return Unknown(), false
			}
			children, valid := nodeArgs(c, node)
			if !valid || len(children) != len(declaration.Dimensions) {
				return Unknown(), false
			}
			indexes := make([]Value, len(children))
			for i, child := range children {
				index, valid := replay(child)
				if !valid || index.Kind != IntegerValue || !index.Constant() {
					return Unknown(), false
				}
				indexes[i] = index
			}
			for i, index := range indexes {
				if declaration.Dimensions[i] <= 0 {
					return Unknown(), false
				}
				if index.Min < 0 || index.Min >= declaration.Dimensions[i] {
					failure = OrderedRuntimeFailure{Kind: OrderedArrayBounds, Node: id, Argument: i, Array: node.Symbol, Index: index.Min, Limit: declaration.Dimensions[i]}
					return Unknown(), false
				}
			}
			return Unknown(), true
		case ExprUnary:
			switch node.Symbol {
			case "++", "--", "++post", "--post":
				target, valid := scalarMutationTarget(c, node)
				if !valid && node.Left != 0 && int(node.Left) < len(c.Nodes) {
					target, _, valid = orderedSystemZeroSlot(c, c.Nodes[node.Left])
				}
				if !valid || !authenticatedScalarMutation(c, target, false) {
					return Unknown(), false
				}
				initial, valid := replay(node.Left)
				if !valid {
					return Unknown(), false
				}
				value, valid := replayUnaryValue(node.Symbol, initial, true)
				if !valid {
					return Unknown(), false
				}
				next, valid := scalarMutationPost(node.Symbol, initial)
				if !valid {
					return Unknown(), false
				}
				name, known := orderedScalarName(c, target.Symbol)
				if !known {
					return Unknown(), false
				}
				writes[name] = update{symbol: target.Symbol, value: next}
				mutations++
				return value, true
			case "+", "-", "!", "~":
				before := mutations
				value, valid := replay(node.Left)
				// Minus reads twice. A pure subtree returns the same value on both reads.
				if node.Symbol == "-" && valid && before != mutations {
					value, valid = replay(node.Left)
				}
				return replayUnaryValue(node.Symbol, value, valid)
			}
		case ExprBinary:
			left, right := node.Left, node.Right
			if contracts.BinaryFor(node.Symbol).DivisorFirst {
				rightValue, valid := replay(right)
				if !valid || !rightValue.Constant() {
					return Unknown(), false
				}
				if rightValue.Min == 0 {
					failure = OrderedRuntimeFailure{Kind: OrderedZeroDivisor, Node: id}
					return Unknown(), false
				}
				leftValue, valid := replay(left)
				if valid && leftValue.Constant() && leftValue.Min == minInt() && rightValue.Min == -1 {
					failure = OrderedRuntimeFailure{Kind: OrderedDivisionOverflow, Node: id}
					return Unknown(), false
				}
				return replayBinaryValues(node.Symbol, leftValue, valid, rightValue, true)
			}
			leftValue, valid := replay(left)
			if !valid {
				return Unknown(), false
			}
			if leftValue.Kind == StringValue && node.Symbol == "+" {
				if kind, known := zeroDivisionActualKind(c, right); known && kind == StringValue {
					replay(right)
				}
				return Unknown(), false
			}
			if !leftValue.Constant() {
				if contracts.BinaryFor(node.Symbol).Lazy {
					return Unknown(), false
				}
				leftKind, leftKnown := zeroDivisionActualKind(c, left)
				rightKind, rightKnown := zeroDivisionActualKind(c, right)
				if !validZeroDivisionBinaryOperator(node.Symbol) || !leftKnown || !rightKnown || leftKind != IntegerValue || rightKind != IntegerValue {
					return Unknown(), false
				}
				rightValue, rightValid := replay(right)
				return replayBinaryValues(node.Symbol, leftValue, true, rightValue, rightValid)
			}
			if value, short := pksyntax.ShortCircuit(node.Symbol, leftValue); short {
				return value, true
			}
			rightValue, valid := replay(right)
			return replayBinaryValues(node.Symbol, leftValue, true, rightValue, valid)
		case ExprCall:
			if node.Provenance != BuiltinProvenance || certificateSummaryCapability(c, node.Symbol) || !validZeroDivisionCallNodeAt(c, id, node) {
				return Unknown(), false
			}
			name := key(node.Symbol)
			count := 1
			switch name {
			case "TOSTR":
				// Only the numeric argument is needed to establish an earlier failure.
				if args, ok := nodeArgs(c, node); ok && (len(args) == 1 || len(args) == 2) {
					replay(args[0])
				}
				return Unknown(), false
			case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT":
			case "GETBIT", "POWER":
				count = 2
			case "BARSTR":
				count = 3
			default:
				return Unknown(), false
			}
			children, valid := nodeArgs(c, node)
			if !valid || len(children) != count {
				return Unknown(), false
			}
			args := make([]Value, len(children))
			for i, child := range children {
				value, valid := replay(child)
				if !valid || value.Kind != IntegerValue || !value.Constant() {
					return Unknown(), false
				}
				args[i] = value
			}
			arg := 0
			if count > 1 {
				arg = 1
			}
			if InvalidNumericArgument(name, arg, args) {
				failure = OrderedRuntimeFailure{Kind: OrderedNumericDomain, Node: id, Builtin: name, Argument: arg}
				return Unknown(), false
			}
			if name == "BARSTR" && InvalidNumericArgument(name, 2, args) {
				failure = OrderedRuntimeFailure{Kind: OrderedNumericDomain, Node: id, Builtin: name, Argument: 2}
				return Unknown(), false
			}
			switch name {
			case "SQRT":
				input := args[0].Min
				if uint64(input) <= 1<<53 {
					root := int(math.Sqrt(float64(input)))
					if root*root == input {
						return Constant(root), true
					}
				}
			case "CBRT":
				if args[0].Min == 0 || args[0].Min == 1 {
					return args[0], true
				}
			case "LOG", "LOG10":
				if args[0].Min == 1 {
					return Constant(0), true
				}
			case "EXPONENT":
				if args[0].Min == 0 {
					return Constant(1), true
				}
			default:
				return replayBuiltinCall(c, node, args, replay)
			}
			return Unknown(), false
		case ExprConditional:
			condition, valid := replay(node.Left)
			if !valid || !condition.Constant() {
				return Unknown(), false
			}
			if condition.Min != 0 {
				return replay(node.Right)
			}
			return replay(node.Third)
		}
		return Unknown(), false
	}
	value, ok := replay(c.Root)
	result := make(map[string]Value, len(writes))
	for _, write := range writes {
		result[write.symbol] = write.value
	}
	if !ok {
		if failure.Kind != OrderedNoFailure {
			return Unknown(), result, false, failure
		}
		return Unknown(), nil, false, failure
	}
	return value, result, true, OrderedRuntimeFailure{}
}

func orderedScalarName(c ExprCertificate, symbol string) (string, bool) {
	symbol = expressionFactNameWithOwner(c.NamePolicy, symbol, c.FunctionOwner)
	if strings.Contains(symbol, ":") {
		return "", false
	}
	base, owner, qualified := strings.Cut(symbol, "@")
	name, known := c.NamePolicy.Normalize(NameVariables, base)
	if qualified {
		owner, ownerKnown := c.NamePolicy.Normalize(NameFunctions, owner)
		if !ownerKnown || owner == "" || strings.Contains(owner, "@") || name != "LOCAL" && name != "ARG" {
			return "", false
		}
		name += "@" + owner
	}
	return name, known && name != ""
}

func orderedSystemZeroSlot(c ExprCertificate, node ExprNode) (ExprNode, ExprNode, bool) {
	if node.Kind != ExprArray || node.Left == 0 || int(node.Left) >= len(c.Nodes) {
		return ExprNode{}, ExprNode{}, false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 1 || args[0] == 0 || int(args[0]) >= len(c.Nodes) {
		return ExprNode{}, ExprNode{}, false
	}
	index := c.Nodes[args[0]]
	if index.Kind != ExprInteger || index.Provenance != LiteralProvenance || index.Value != Constant(0) ||
		!arrayFactBindingMatches(c, node, args, []Value{Constant(0)}) {
		return ExprNode{}, ExprNode{}, false
	}
	fact := c.Nodes[node.Left]
	target := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: node.Symbol, Present: fact.Present}
	if fact.Provenance != MutableFactProvenance || !fact.Present || !authenticatedScalarMutation(c, target, false) {
		return ExprNode{}, ExprNode{}, false
	}
	return target, fact, true
}

func orderedExpressionContains(c ExprCertificate, root, target uint32, visiting []bool) bool {
	if root == 0 || int(root) >= len(c.Nodes) || visiting[root] {
		return false
	}
	if root == target {
		return true
	}
	visiting[root] = true
	defer func() { visiting[root] = false }()
	node := c.Nodes[root]
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		return orderedExpressionContains(c, node.Left, target, visiting)
	case ExprBinary:
		return orderedExpressionContains(c, node.Left, target, visiting) || orderedExpressionContains(c, node.Right, target, visiting)
	case ExprConditional:
		return orderedExpressionContains(c, node.Left, target, visiting) || orderedExpressionContains(c, node.Right, target, visiting) ||
			orderedExpressionContains(c, node.Third, target, visiting)
	case ExprArray, ExprCall:
		children, ok := nodeArgs(c, node)
		if ok {
			for _, child := range children {
				if orderedExpressionContains(c, child, target, visiting) {
					return true
				}
			}
		}
	}
	return false
}
