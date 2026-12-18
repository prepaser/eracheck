package check

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type divisionExpressionContext struct {
	analyzer *Checker
	reader   expr.Reader
	kinds    map[model.ExprID]literalDivisionExpressionType
}

func (a *Checker) invalidDivisionConstruction(reader expr.Reader, id model.ExprID) bool {
	context := divisionExpressionContext{analyzer: a, reader: reader, kinds: map[model.ExprID]literalDivisionExpressionType{}}
	return context.kind(id) == literalDivisionInvalid
}

// Restructuring visits both branches, but folds an operator only when all
// its operands are constant. A dynamic operand can still be safe to prepare.
func (a *Checker) literalDivisionRestructuringRisk(reader expr.Reader, id model.ExprID, guarded func(string) bool, includeDirect bool) bool {
	type state uint8
	const (
		blocked state = iota
		folded
		dynamic
		zeroDivisor
	)
	var visit func(model.ExprID, bool) state
	visitOperands := func(ids []model.ExprID, selector bool) state {
		result := folded
		for _, child := range ids {
			switch next := visit(child, selector); next {
			case blocked, zeroDivisor:
				return next
			case dynamic:
				result = dynamic
			}
		}
		return result
	}
	visit = func(id model.ExprID, selector bool) state {
		if id == 0 {
			return folded
		}
		node, ok := reader.Expr(id)
		if !ok {
			return blocked
		}
		switch node.Kind {
		case model.ExprInteger:
			return folded
		case model.ExprString:
			if node.FormattedDynamic() {
				return blocked
			}
			return folded
		case model.ExprName:
			if a.dynamicIntegerOperand(reader, node) {
				return dynamic
			}
			return blocked
		case model.ExprArray:
			args := reader.ExprArgs(node)
			if len(args) == 1 && a.knownRestructuringArray(reader, node) && visit(args[0], true) == zeroDivisor {
				return zeroDivisor
			}
			return blocked
		case model.ExprUnary:
			child := visit(node.Left, selector)
			if child == dynamic {
				switch reader.Symbol(node.Symbol()) {
				case "+", "-", "!", "~":
					return dynamic
				default:
					return blocked
				}
			}
			if child != folded {
				return child
			}
		case model.ExprBinary:
			left := visit(node.Left, selector)
			if left == blocked || left == zeroDivisor {
				return left
			}
			right := visit(node.Right, selector)
			if right == blocked || right == zeroDivisor {
				return right
			}
			if left == dynamic || right == dynamic {
				return dynamic
			}
			op := reader.Symbol(node.Symbol())
			if (selector || includeDirect) && (op == "/" || op == "%") {
				divisor := expr.EvaluateID(reader, node.Right, nil, Key, a.resolveIntegerCall)
				if divisor.Known && divisor.Fault == "" && divisor.Value == 0 {
					return zeroDivisor
				}
			}
		case model.ExprConditional:
			if next := visitOperands([]model.ExprID{node.Left, node.Right, node.Third}, selector); next != folded {
				return next
			}
		case model.ExprCall:
			name := reader.Symbol(node.Symbol())
			spec, known := a.builtinSpec(name)
			if !known || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || guarded != nil && guarded(name) {
				return blocked
			}
			args := reader.ExprArgs(node)
			switch spec.Name {
			case "GETBIT":
				if a.config.Engine == "emuera-em" && len(args) == 2 && (a.source != nil || a.host != nil) {
					first, firstOK := reader.Expr(args[0])
					if firstOK && first.Kind == model.ExprName {
						name := a.names.VariableReference(reader.Symbol(first.Symbol()))
						variable, known := a.variable(name)
						if known && variable.TypeKnown && !variable.String && !variable.Character && !variable.Constant && !variable.Ref && !variable.UnknownArray && len(variable.Dimensions) <= 1 {
							if next := visit(args[1], selector); next == blocked || next == zeroDivisor {
								return next
							}
							return dynamic
						}
					}
				}
			case "GETNUM", "ERDNAME":
				if len(args) < 2 {
					return blocked
				}
				keyState := visit(args[1], selector)
				if keyState == zeroDivisor {
					return zeroDivisor
				}
				key, keyOK := reader.Expr(args[1])
				literalKey := keyOK && key.Kind == model.ExprString && !key.FormattedDynamic()
				if spec.Name == "ERDNAME" {
					value := expr.EvaluateID(reader, args[1], nil, Key, a.resolveIntegerCall)
					literalKey = keyState == folded && value.Known && value.Fault == ""
				}
				target, targetOK := reader.Expr(args[0])
				if len(args) > 2 && literalKey && targetOK && target.Kind == model.ExprName && a.names.VariableReference(reader.Symbol(target.Symbol())) != "RAND" && a.knownRestructuringArray(reader, target) {
					if array, ok := reader.Expr(args[2]); ok && array.Kind == model.ExprArray && a.knownRestructuringArray(reader, array) {
						indexes := reader.ExprArgs(array)
						if len(indexes) == 1 && literalDivisionRisk(reader, indexes[0], a.resolveIntegerCall, a.builtinSpec, guarded, a.literalArrayReductionFails) {
							return zeroDivisor
						}
					}
				}
				return blocked
			case "REPLACE":
				return blocked
			case "STRJOIN":
				if len(args) != 0 {
					args = args[1:]
				}
			}
			result := visitOperands(args, selector)
			if result == blocked || result == zeroDivisor {
				return result
			}
			if !spec.Foldable || spec.Name == "GETBIT" {
				return blocked
			}
			if result == dynamic {
				if _, ok := expr.Call(spec.Name, make([]int, len(args))); ok {
					return dynamic
				}
				return blocked
			}
		default:
			return blocked
		}
		result := expr.EvaluateID(reader, id, nil, Key, a.resolveIntegerCall)
		if result.Known && result.Fault == "" {
			return folded
		}
		return blocked
	}
	return visit(id, false) == zeroDivisor
}

func (a *Checker) dynamicIntegerOperand(reader expr.Reader, node model.ExprNode) bool {
	if !a.names.VariableKnown() {
		return false
	}
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	if name == "ARG" {
		available, known := runtimeSystemVariableAvailable(name, a.config.Engine)
		return known && available
	}
	if !a.knownRestructuringArray(reader, node) {
		return false
	}
	if a.source != nil || a.host != nil {
		if variable, found := a.variable(name); found {
			return !variable.Constant && !variable.String && !variable.Ref
		}
	}
	system, found := contracts.SystemVariable(name)
	return found && !system.Constant && system.Value == contracts.VariableInteger
}

func (a *Checker) knownRestructuringArray(reader expr.Reader, node model.ExprNode) bool {
	if !a.names.VariableKnown() {
		return false
	}
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	if a.source != nil || a.host != nil {
		if symbol, known := a.variable(name); known {
			return symbol.TypeKnown && !symbol.Character && !symbol.UnknownArray && len(symbol.Dimensions) == 1
		}
	}
	spec, known := contracts.SystemVariable(name)
	available, availabilityKnown := runtimeSystemVariableAvailable(name, a.config.Engine)
	return known && availabilityKnown && available && spec.Rank == 1 && spec.Storage != contracts.VariableCharacter
}

func (c *divisionExpressionContext) kind(id model.ExprID) literalDivisionExpressionType {
	if kind, found := c.kinds[id]; found {
		return kind
	}
	kind := literalDivisionNodeKind(c.reader, id, c.kind)
	node, ok := c.reader.Expr(id)
	if ok && kind != literalDivisionInvalid {
		switch node.Kind {
		case model.ExprName, model.ExprArray:
			if node.Kind == model.ExprArray {
				if dimensions, known := c.analyzer.literalArrayDimensions(c.reader, node); known && len(c.reader.ExprArgs(node)) != len(dimensions) {
					kind = literalDivisionInvalid
					break
				}
			}
			name := c.analyzer.names.VariableReference(c.reader.Symbol(node.Symbol()))
			if name == "RAND" && c.analyzer.loader.Runtime.CompatiRAND != model.TriEnabled {
				args := c.reader.ExprArgs(node)
				if node.Kind == model.ExprName || len(args) == 0 {
					kind = literalDivisionInvalid
					break
				}
				if index, found := c.reader.Expr(args[0]); found && (index.Kind == model.ExprInteger && index.Integer() == 0 || index.Kind == model.ExprString && !index.FormattedDynamic()) {
					kind = literalDivisionInvalid
					break
				}
			}
			stringValue, known := c.analyzer.variableValueType(name)
			if !known {
				binding := c.analyzer.predeclaredLocal(c.reader.Symbol(node.Symbol()))
				stringValue, known = binding.string, binding.known
			}
			if known {
				kind = literalDivisionInteger
				if stringValue {
					kind = literalDivisionString
				}
			}
		case model.ExprUnary:
			switch c.reader.Symbol(node.Symbol()) {
			case "++", "--", "++post", "--post":
				if target, found := c.reader.Expr(node.Left); found {
					name := c.reader.Symbol(target.Symbol())
					declaration, known := c.analyzer.variable(c.analyzer.names.VariableReference(name))
					if known && declaration.Constant || !known && c.analyzer.predeclaredLocal(name).constant {
						kind = literalDivisionInvalid
					}
				}
			}
		case model.ExprCall:
			name := c.reader.Symbol(node.Symbol())
			if spec, known := c.analyzer.builtinSpec(name); known && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled {
				if c.invalidCall(node, spec) {
					kind = literalDivisionInvalid
				} else {
					kind = literalDivisionInteger
					if spec.Return == contracts.BuiltinString {
						kind = literalDivisionString
					}
				}
			}
		}
	}
	c.kinds[id] = kind
	return kind
}

func (c *divisionExpressionContext) invalidCall(node model.ExprNode, spec contracts.BuiltinSpec) bool {
	contract := spec.MethodContractForEngine(c.analyzer.config.Engine)
	ids := c.reader.ExprArgs(node)
	sources := make([]string, len(ids))
	arguments := make([]model.Argument, len(ids))
	for i, id := range ids {
		if id != 0 {
			kind := c.kind(id)
			sources[i] = "value"
			arguments[i] = model.Argument{Source: sources[i], ValueKnown: kind == literalDivisionInteger || kind == literalDivisionString, ValueString: kind == literalDivisionString}
		}
	}
	issues, proceed, counted := contracts.CheckBuiltinMethodShape(model.Location{}, spec.Name, sources, contract, spec.CountContractsForEngine(c.analyzer.config.Engine))
	if len(issues) != 0 {
		return true
	}
	if !proceed {
		return false
	}
	if counted {
		countContract, known := contracts.CountMethodContract(spec.Name, len(ids))
		if !known {
			return false
		}
		contract = &countContract
	}
	if contract == nil {
		return false
	}
	return len(contracts.CheckBuiltinMethodTypes(model.Location{}, spec.Name, arguments, *contract, spec.Name == "RAND")) != 0
}

func (a *Checker) predeclaredLocal(name string) localTypeBinding {
	if a.source != nil {
		declaration, known := a.source.Predeclared(name)
		return localTypeBinding{string: declaration.String, known: known, constant: declaration.Constant && known}
	}
	if a.unknownConditionalVariable(name) {
		return localTypeBinding{}
	}
	owner := a.names.FunctionDefinitionOrFunction(a.function)
	if base, function, qualified := splitQualifiedLocal(name); qualified {
		name, owner = base, a.names.FunctionDefinitionOrFunction(function)
	}
	if a.host == nil {
		return localTypeBinding{}
	}
	value := a.host.Variable(owner, a.names.Variable(name))
	if value.Status != LookupKnown {
		return localTypeBinding{}
	}
	return localTypeBinding{string: value.Declaration.String, known: true, constant: value.Declaration.Constant}
}

type arrayReductionStatus uint8

const (
	arrayReductionComplete arrayReductionStatus = iota
	arrayReductionFailed
	arrayReductionUnknown
)

type arrayReductionFailure func(expr.Reader, model.ExprNode, int) arrayReductionStatus

func (a *Checker) literalArrayDimensions(reader expr.Reader, node model.ExprNode) ([]int, bool) {
	if !a.names.VariableKnown() || a.source == nil && a.host == nil {
		return nil, false
	}
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	if name == "ARG" || name == "ARGS" {
		return nil, false
	}
	declaration, known := a.variable(name)
	if !known || !declaration.TypeKnown || declaration.Ref || declaration.Character || declaration.UnknownArray || len(declaration.Dimensions) == 0 || len(declaration.Dimensions) > 3 {
		return nil, false
	}
	for _, size := range declaration.Dimensions {
		if size <= 0 {
			return nil, false
		}
	}
	return declaration.Dimensions, true
}

func (a *Checker) literalArrayReductionFails(reader expr.Reader, node model.ExprNode, selector int) arrayReductionStatus {
	dimensions, known := a.literalArrayDimensions(reader, node)
	args := reader.ExprArgs(node)
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	var declaration model.ValueDeclaration
	var declared bool
	if a.source != nil || a.host != nil {
		if symbol, ok := a.variable(name); ok {
			declaration = model.ValueDeclaration{Dimensions: symbol.Dimensions, String: symbol.String, Character: symbol.Character, Ref: symbol.Ref, Constant: symbol.Constant, UnknownArray: symbol.UnknownArray}
			declared = symbol.TypeKnown
		}
	}
	for i, arg := range args {
		if selector >= 0 && i != selector {
			continue
		}
		if selector < 0 && known && len(args) == len(dimensions) {
			if value := expr.EvaluateID(reader, arg, nil, Key, a.resolveIntegerCall); value.Known && value.Fault == "" && (value.Value < 0 || value.Value >= dimensions[i]) {
				return arrayReductionFailed
			}
		}
		context := divisionExpressionContext{analyzer: a, reader: reader, kinds: map[model.ExprID]literalDivisionExpressionType{}}
		kind := context.kind(arg)
		if kind == literalDivisionInteger || kind == literalDivisionInvalid || !a.literalConstructionExpression(reader, arg) {
			continue
		}
		key, ok := a.literalConstructionString(reader, arg)
		if !ok {
			return arrayReductionUnknown
		}
		if key == "" && known && len(args) == len(dimensions) {
			return arrayReductionFailed
		}
		value, found := contracts.ResolveStringIndexValueWithDeclaration(a.loader.CSVNameTables, a.loader.ERDNameTables, name, i, key, declaration, declared, a.loader.Aliases)
		allowed := contracts.StringIndexContractWithDeclarationsAndAliases(a.loader.CSVNameTables, a.loader.ERDNameTables, func(string) (model.ValueDeclaration, bool) { return declaration, declared }, a.loader.Aliases, a.config.Engine)
		if !found || !allowed(name, i, key) || selector < 0 && (value < 0 || known && (i >= len(dimensions) || value >= dimensions[i])) {
			return arrayReductionUnknown
		}
	}
	return arrayReductionComplete
}

func (a *Checker) literalConstructionExpression(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return true
	case model.ExprName:
		name := reader.Symbol(node.Symbol())
		if a.source != nil || a.host != nil {
			if symbol, known := a.variable(a.names.VariableReference(name)); known {
				return symbol.Constant
			}
		}
		binding := a.predeclaredLocal(name)
		return !binding.known || binding.constant
	case model.ExprArray:
		if a.source != nil || a.host != nil {
			if symbol, known := a.variable(a.names.VariableReference(reader.Symbol(node.Symbol()))); known && !symbol.Constant {
				return false
			}
		}
		for _, arg := range reader.ExprArgs(node) {
			if !a.literalConstructionExpression(reader, arg) {
				return false
			}
		}
		return true
	case model.ExprUnary:
		switch reader.Symbol(node.Symbol()) {
		case "++", "--", "++post", "--post":
			return false
		}
		return a.literalConstructionExpression(reader, node.Left)
	case model.ExprBinary:
		return a.literalConstructionExpression(reader, node.Left) && a.literalConstructionExpression(reader, node.Right)
	case model.ExprConditional:
		return a.literalConstructionExpression(reader, node.Left) && a.literalConstructionExpression(reader, node.Right) && a.literalConstructionExpression(reader, node.Third)
	case model.ExprCall:
		spec, known := a.builtinSpec(reader.Symbol(node.Symbol()))
		if !known {
			return true
		}
		if spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable {
			return false
		}
		for _, arg := range reader.ExprArgs(node) {
			if !a.literalConstructionExpression(reader, arg) {
				return false
			}
		}
		return true
	}
	return true
}

func (a *Checker) literalConstructionString(reader expr.Reader, id model.ExprID) (string, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprString:
		return reader.Symbol(node.Symbol()), !node.FormattedDynamic()
	case model.ExprName:
		return a.constantStringExpressionForFunction(a.function, reader.Symbol(node.Symbol()))
	case model.ExprBinary:
		switch reader.Symbol(node.Symbol()) {
		case "+":
			left, leftOK := a.literalConstructionString(reader, node.Left)
			right, rightOK := a.literalConstructionString(reader, node.Right)
			if leftOK && rightOK && len(left)+len(right) <= contracts.FoldedStringLimit {
				return left + right, true
			}
		case "*":
			str, count := node.Left, node.Right
			value, known := a.literalConstructionString(reader, str)
			if !known {
				str, count = count, str
				value, known = a.literalConstructionString(reader, str)
			}
			repeat := expr.EvaluateID(reader, count, nil, Key, a.resolveIntegerCall)
			if known && repeat.Known && repeat.Fault == "" && repeat.Value >= 0 && repeat.Value < contracts.StringRepeatLimit && len(value) <= contracts.FoldedStringLimit/(repeat.Value+1) {
				return strings.Repeat(value, repeat.Value), true
			}
		}
	case model.ExprConditional:
		condition := expr.EvaluateID(reader, node.Left, nil, Key, a.resolveIntegerCall)
		if condition.Known && condition.Fault == "" {
			if condition.Value != 0 {
				return a.literalConstructionString(reader, node.Right)
			}
			return a.literalConstructionString(reader, node.Third)
		}
	case model.ExprCall:
		args := reader.ExprArgs(node)
		spec, known := a.builtinSpec(reader.Symbol(node.Symbol()))
		if known && spec.Name == "TOSTR" && len(args) == 1 {
			value := expr.EvaluateID(reader, args[0], nil, Key, a.resolveIntegerCall)
			if value.Known && value.Fault == "" && (value.Value >= 0 || a.config.Engine == "emuera-em") {
				return strconv.Itoa(value.Value), true
			}
		}
	}
	return "", false
}
