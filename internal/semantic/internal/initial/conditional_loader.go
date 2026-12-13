package initial

import (
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (e *Engine) loaderStringExpression(functionName string, reader expr.Reader, id model.ExprID, number func(model.ExprID) expr.Result, visit func(model.ExprID), faulted func() bool, fail, opaque func()) (string, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprString:
		if !node.FormattedDynamic() {
			return reader.Symbol(node.Symbol()), true
		}
	case model.ExprName:
		name := reader.Symbol(node.Symbol())
		switch e.loaderStringNameStatus(functionName, name) {
		case namedReadInvalid:
			fail()
			return "", false
		case namedReadUnknown:
			opaque()
			return "", false
		}
		return e.StringConstant(functionName, name)
	case model.ExprBinary:
		if reader.Symbol(node.Symbol()) == "+" {
			left, leftOK := e.loaderStringExpression(functionName, reader, node.Left, number, visit, faulted, fail, opaque)
			if faulted() {
				return "", false
			}
			if !leftOK && e.loaderArgumentMayAbort(functionName, reader, node.Left) {
				opaque()
				return "", false
			}
			right, rightOK := e.loaderStringExpression(functionName, reader, node.Right, number, visit, faulted, fail, opaque)
			return left + right, leftOK && rightOK
		}
	case model.ExprCall:
		args := reader.ExprArgs(node)
		raw := reader.Symbol(node.Symbol())
		name := e.host.Policy().Function(raw)
		if _, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, raw); !known || !e.loaderBuiltinResolved(raw) {
			opaque()
			return "", false
		}
		if name == "TOSTR" && (len(args) == 1 || len(args) == 2) {
			value := number(args[0])
			if faulted() {
				return "", false
			}
			format := ""
			if len(args) == 2 {
				var known bool
				format, known = e.loaderStringExpression(functionName, reader, args[1], number, visit, faulted, fail, opaque)
				if !known || faulted() {
					return "", false
				}
			}
			if value.Known && value.Fault == "" {
				engine := e.loaderEngine
				if engine == "" {
					engine = e.host.Policy().Engine()
				}
				if value.Value < 0 && engine != "emuera-em" {
					return "", false
				}
				return loaderDecimalFormat(value.Value, format)
			}
			return "", false
		}
	}
	visit(id)
	return "", false
}

func loaderDecimalFormat(value int, format string) (string, bool) {
	width := 0
	if format != "" {
		if format[0] != 'D' && format[0] != 'd' || len(format) > 4 {
			return "", false
		}
		for _, c := range format[1:] {
			if c < '0' || c > '9' {
				return "", false
			}
			width = width*10 + int(c-'0')
		}
		if width > 128 {
			return "", false
		}
	}
	text := strconv.Itoa(value)
	negative := strings.HasPrefix(text, "-")
	digits := strings.TrimPrefix(text, "-")
	if width > len(digits) {
		digits = strings.Repeat("0", width-len(digits)) + digits
	}
	if negative {
		digits = "-" + digits
	}
	return digits, true
}

func (e *Engine) loaderPureStringValue(functionName string, reader expr.Reader, id model.ExprID, constants map[string]int) (string, bool) {
	visits := 0
	var pure func(model.ExprID) bool
	pure = func(current model.ExprID) bool {
		visits++
		if visits > maxLoaderMutationVisits {
			return false
		}
		node, ok := reader.Expr(current)
		if !ok || node.FormattedDynamic() {
			return false
		}
		if node.Kind == model.ExprUnary {
			op := reader.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return false
			}
		}
		if node.Kind == model.ExprCall {
			raw := reader.Symbol(node.Symbol())
			if !e.loaderBuiltinResolved(raw) || !e.host.LoaderBuiltin(raw) {
				return false
			}
		}
		for _, child := range expressionChildren(reader, node) {
			if !pure(child) {
				return false
			}
		}
		return true
	}
	if !pure(id) {
		return "", false
	}
	failed := false
	number := func(child model.ExprID) expr.Result {
		return expr.EvaluateID(reader, child, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	}
	value, known := e.loaderStringExpression(functionName, reader, id, number, func(model.ExprID) { failed = true }, func() bool { return failed }, func() { failed = true }, func() { failed = true })
	return value, known && !failed
}

func (e *Engine) loaderExistingColumn(functionName string, reader expr.Reader, args []model.ExprID, constants map[string]int) bool {
	if len(args) < 2 || e.loaderResourceState("DT_COLUMN_ADD", reader, args) != loaderResourcePresent {
		return false
	}
	table, ok := reader.Expr(args[0])
	if !ok || table.Kind != model.ExprString || table.FormattedDynamic() {
		return false
	}
	column, known := e.loaderPureStringValue(functionName, reader, args[1], constants)
	if !known {
		return false
	}
	present, known := e.LoaderColumnPresence(reader.Symbol(table.Symbol()), column)
	return known && present
}

func (e *Engine) loaderStringNameStatus(functionName, raw string) namedReadStatus {
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return namedReadUnknown
	}
	resolver, ok := e.host.(interface{ NamedVariableCertain(string, string) bool })
	if !ok || !resolver.NamedVariableCertain(functionName, raw) {
		return namedReadUnknown
	}
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 || variable.Character || variable.Ref || variable.UnknownArray {
				return namedReadUnknown
			}
			if len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
				return namedReadUnknown
			}
			if !variable.String || len(variable.Dimensions) > 1 {
				return namedReadInvalid
			}
			return namedReadValid
		}
	}
	if variable, found := e.host.Global(name); found {
		if !variable.Known || variable.Count != 1 || variable.Character || variable.UnknownArray {
			return namedReadUnknown
		}
		if len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
			return namedReadUnknown
		}
		if !variable.String || len(variable.Dimensions) > 1 {
			return namedReadInvalid
		}
		return namedReadValid
	}
	if declaration, known := e.loaderSystemGlobal(name); known && !declaration.Character && !declaration.UnknownArray {
		if !declaration.String || len(declaration.Dimensions) > 1 {
			return namedReadInvalid
		}
		return namedReadValid
	}
	return namedReadUnknown
}

func (e *Engine) loaderNumericNameStatus(functionName, raw string) namedReadStatus {
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return namedReadUnknown
	}
	if name == "__INT_MAX__" || name == "__INT_MIN__" {
		return namedReadValid
	}
	resolver, ok := e.host.(interface{ NamedVariableCertain(string, string) bool })
	if !ok || !resolver.NamedVariableCertain(functionName, raw) {
		return namedReadUnknown
	}
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 || variable.Character || variable.Ref || variable.UnknownArray {
				return namedReadUnknown
			}
			if len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
				return namedReadUnknown
			}
			if variable.String || len(variable.Dimensions) > 1 {
				return namedReadInvalid
			}
			return namedReadValid
		}
	}
	if variable, found := e.host.Global(name); found {
		if !variable.Known || variable.Count != 1 || variable.Character || variable.UnknownArray {
			return namedReadUnknown
		}
		if len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
			return namedReadUnknown
		}
		if variable.String || len(variable.Dimensions) > 1 {
			return namedReadInvalid
		}
		return namedReadValid
	}
	if name != "RAND" && e.host.MetadataSystemVariable(name) && !e.loaderVariableSizeFacts.Forbidden[name] && !e.loaderVariableSizeFacts.Unknown[name] {
		if declaration, storage, found := contracts.SystemVariableDeclaration(name); found && storage != contracts.VariableLocal && !declaration.Character && !declaration.String {
			if len(declaration.Dimensions) > 1 {
				return namedReadInvalid
			}
			return namedReadValid
		}
	}
	return namedReadUnknown
}

func (e *Engine) loaderNumericWritableStatus(functionName, raw string) namedReadStatus {
	status := e.loaderNumericNameStatus(functionName, raw)
	if status != namedReadValid {
		return status
	}
	name := e.host.Policy().Variable(raw)
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			if variable.Constant {
				return namedReadInvalid
			}
			return namedReadValid
		}
	}
	if variable, found := e.host.Global(name); found {
		if variable.Constant {
			return namedReadInvalid
		}
		return namedReadValid
	}
	if spec, found := contracts.SystemVariable(name); found {
		if !spec.Writable {
			return namedReadInvalid
		}
		return namedReadValid
	}
	return namedReadUnknown
}

func (e *Engine) loaderBuiltinResolved(name string) bool {
	resolver, ok := e.host.(interface{ BuiltinResolved(string) bool })
	return ok && resolver.BuiltinResolved(name)
}

func loaderResourceBuiltin(name string, count int) bool {
	if isGuardedLoaderResource(name) {
		return true
	}
	if _, ok := additionalResourceGuardFor(name, count); ok {
		return true
	}
	if _, ok := multiResourceArgumentPlanFor(name); ok {
		return true
	}
	if _, _, ok := additionalResourceCreationState(name); ok {
		return true
	}
	switch name {
	case "XML_DOCUMENT", "XML_RELEASE", "DT_RELEASE", "DT_FROMXML", "MAP_RELEASE", "GDISPOSE":
		return true
	default:
		return false
	}
}

func (e *Engine) loaderArgumentMayAbort(functionName string, reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return true
	}
	switch node.Kind {
	case model.ExprString:
		return node.FormattedDynamic()
	case model.ExprName:
		if e.loaderArgumentString(functionName, reader, id) {
			return e.loaderStringNameStatus(functionName, reader.Symbol(node.Symbol())) != namedReadValid
		}
		return e.loaderNumericNameStatus(functionName, reader.Symbol(node.Symbol())) != namedReadValid
	case model.ExprCall:
		raw := reader.Symbol(node.Symbol())
		name, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, raw)
		if !known {
			return true
		}
		args := reader.ExprArgs(node)
		if name == "RAND" && e.loaderBuiltinResolved(raw) && len(args) == 1 {
			if bound, known := loaderPureInteger(reader, args[0]); known && bound > 0 && int64(bound) <= 1<<31-1 {
				return false
			}
		}
		if name == "TOSTR" && e.loaderBuiltinResolved(raw) && len(args) == 1 {
			return e.loaderArgumentMayAbort(functionName, reader, args[0])
		}
		return true
	case model.ExprArray:
		return !e.loaderNumericArrayReadSafe(functionName, reader, node)
	case model.ExprUnary:
		op := reader.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			child, found := reader.Expr(node.Left)
			if !found || child.Kind != model.ExprName || e.loaderNumericWritableStatus(functionName, reader.Symbol(child.Symbol())) != namedReadValid {
				return true
			}
		}
	case model.ExprBinary:
		if op := reader.Symbol(node.Symbol()); op == "/" || op == "%" {
			divisor, known := loaderPureInteger(reader, node.Right)
			if !known || divisor == 0 {
				return true
			}
			if divisor == -1 {
				left, known := loaderPureInteger(reader, node.Left)
				if !known || left == expr.MinInteger() {
					return true
				}
			}
		}
	}
	for _, child := range expressionChildren(reader, node) {
		if e.loaderArgumentMayAbort(functionName, reader, child) {
			return true
		}
	}
	return false
}

func (e *Engine) loaderNumericArrayReadSafe(functionName string, reader expr.Reader, node model.ExprNode) bool {
	raw := reader.Symbol(node.Symbol())
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return false
	}
	resolver, ok := e.host.(interface{ NamedVariableCertain(string, string) bool })
	if !ok || !resolver.NamedVariableCertain(functionName, raw) {
		return false
	}
	var dimensions []int
	local := false
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			local = true
			if !variable.TypeKnown || variable.Count > 1 || variable.String || variable.Character || variable.Ref || variable.UnknownArray {
				return false
			}
			dimensions = variable.Dimensions
		}
	}
	if !local {
		variable, found := e.host.Global(name)
		if !found || !variable.Known || variable.Count != 1 || variable.String || variable.Character || variable.UnknownArray {
			return false
		}
		dimensions = variable.Dimensions
	}
	args := reader.ExprArgs(node)
	if len(dimensions) == 0 || len(args) != len(dimensions) {
		return false
	}
	for index, arg := range args {
		value, known := loaderPureInteger(reader, arg)
		if !known || value < 0 || dimensions[index] <= 0 || value >= dimensions[index] {
			return false
		}
	}
	return true
}

func (e *Engine) loaderArgumentString(functionName string, reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprString:
		return true
	case model.ExprName:
		name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
		if scope, exists := e.host.Scope(functionName); exists {
			if symbol, found := scope.Variable(name); found {
				return symbol.String
			}
		}
		if symbol, found := e.host.Global(name); found {
			return symbol.String
		}
		if declaration, known := e.loaderSystemGlobal(name); known {
			return declaration.String
		}
	case model.ExprCall:
		if spec, known := contracts.BuiltinView(e.host.Policy().Function(reader.Symbol(node.Symbol()))); known {
			return spec.Return == contracts.BuiltinString
		}
	case model.ExprBinary:
		return reader.Symbol(node.Symbol()) == "+" && e.loaderArgumentString(functionName, reader, node.Left)
	case model.ExprConditional:
		return e.loaderArgumentString(functionName, reader, node.Right)
	}
	return false
}

func (e *Engine) visitConditionalLoaderArguments(functionName, name string, reader expr.Reader, args []model.ExprID, number func(model.ExprID) expr.Result, visit, invalidate func(model.ExprID), faulted func() bool, fail, opaque, caught func()) bool {
	if len(args) == 0 {
		return false
	}
	switch name {
	case "GETSPCHARA", "GETCHARA", "ENCODETOUNI", "ALLSAMES", "ENUMFILES", "DT_FROMXML", "LOADTEXT", "SAVETEXT":
		if !e.loaderBuiltinResolved(name) {
			opaque()
			return true
		}
	}
	switch name {
	case "LOADTEXT", "SAVETEXT":
		engine := e.loaderEngine
		if engine == "" {
			engine = e.host.Policy().Engine()
		}
		index := 0
		if name == "SAVETEXT" {
			index = 1
			_, known := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
			if faulted() || len(args) < 2 {
				return true
			}
			if !known && e.loaderArgumentMayAbort(functionName, reader, args[0]) {
				opaque()
				return true
			}
		}
		if engine == "emuera-em" {
			order, _ := expr.TextFileArgumentOrder(name, engine, len(args))
			for _, position := range order {
				if name != "SAVETEXT" || position != 0 {
					visit(args[position])
				}
			}
			return true
		}
		if engine != "emuera-1824" && len(args) > index+1 {
			for _, arg := range args[index:] {
				invalidate(arg)
			}
			opaque()
			return true
		}
		value := number(args[index])
		if faulted() || len(args) == index+1 || value.Known && (value.Value < 0 || int64(value.Value) > 1<<31-1) {
			return true
		}
		if !value.Known {
			for _, arg := range args[index+1:] {
				invalidate(arg)
			}
			opaque()
			return true
		}
		for _, arg := range args[index+1:] {
			visit(arg)
		}
		return true
	case "ENUMFILES":
		directory, known := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
		if faulted() || len(args) == 1 {
			return true
		}
		if !known && e.loaderArgumentMayAbort(functionName, reader, args[0]) {
			opaque()
			return true
		}
		reachable, certain := false, false
		if known {
			reachable, certain = expr.EnumFilesArgumentsReachable(directory)
		}
		if certain && !reachable {
			return true
		}
		for _, arg := range args[1:min(len(args), 3)] {
			if certain {
				visit(arg)
			} else {
				invalidate(arg)
				if e.loaderArgumentMayAbort(functionName, reader, arg) {
					opaque()
					return true
				}
			}
		}
		return true
	case "DT_FROMXML":
		if len(args) != 3 {
			return false
		}
		key, keyKnown := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
		if faulted() {
			return true
		}
		if !keyKnown {
			if e.loaderArgumentMayAbort(functionName, reader, args[0]) {
				opaque()
				return true
			}
			invalidate(args[1])
			invalidate(args[2])
			e.MarkLoaderResourcesUnknown()
			return true
		}
		schema, schemaKnown := e.loaderStringExpression(functionName, reader, args[1], number, visit, faulted, fail, opaque)
		if faulted() {
			caught()
			return true
		}
		if schemaKnown && literal.XMLDocumentInvalid(schema) {
			return true
		}
		invalidate(args[2])
		resource := "dt:" + key
		if e.loaderResources[resource] != loaderResourcePresent {
			e.loaderResources[resource] = loaderResourceUnknown
		}
		e.loaderResources["dtshape:"+resource] = loaderResourceUnknown
		e.loaderResources["dtcolumns:"+resource] = loaderResourceUnknown
		return true
	case "GETSPCHARA":
		if e.loaderSPCharacters == model.TriDisabled {
			fail()
			return true
		}
		if e.loaderSPCharacters == model.TriUnknown {
			opaque()
			return true
		}
	case "GETCHARA":
		visit(args[0])
		if faulted() || len(args) < 2 || e.loaderSPCharacters == model.TriDisabled {
			return true
		}
		if e.loaderSPCharacters == model.TriUnknown {
			invalidate(args[1])
			if e.loaderArgumentMayAbort(functionName, reader, args[1]) {
				opaque()
			}
		} else {
			visit(args[1])
		}
		return true
	case "ENCODETOUNI":
		first, known := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
		if faulted() || len(args) < 2 || known && first == "" {
			return true
		}
		if !known {
			invalidate(args[1])
			opaque()
		} else {
			position := number(args[1])
			if faulted() {
				return true
			}
			if !position.Known || position.Fault != "" {
				opaque()
			} else {
				units := utf16.Encode([]rune(first))
				if position.Value < 0 || position.Value >= len(units) {
					fail()
				} else {
					unit := units[position.Value]
					if unit >= 0xdc00 && unit <= 0xdfff {
						fail()
					} else if unit >= 0xd800 && unit <= 0xdbff && (position.Value+1 >= len(units) || units[position.Value+1] < 0xdc00 || units[position.Value+1] > 0xdfff) {
						fail()
					}
				}
			}
		}
		return true
	case "ALLSAMES":
		stringArgs := e.loaderArgumentString(functionName, reader, args[0])
		var firstString string
		var firstInt expr.Result
		var known bool
		if stringArgs {
			firstString, known = e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
		} else {
			firstInt = number(args[0])
			known = firstInt.Known && firstInt.Fault == ""
		}
		if faulted() {
			return true
		}
		if !known && e.loaderArgumentMayAbort(functionName, reader, args[0]) {
			opaque()
			return true
		}
		for index := 1; index < len(args); index++ {
			if index > 1 && !known {
				for _, arg := range args[index:] {
					invalidate(arg)
					if e.loaderArgumentMayAbort(functionName, reader, arg) {
						opaque()
						return true
					}
				}
				return true
			}
			if stringArgs {
				value, ok := e.loaderStringExpression(functionName, reader, args[index], number, visit, faulted, fail, opaque)
				if known && ok && value != firstString {
					return true
				}
				known = known && ok
			} else {
				value := number(args[index])
				if known && value.Known && value.Fault == "" && value.Value != firstInt.Value {
					return true
				}
				known = known && value.Known && value.Fault == ""
			}
			if faulted() {
				return true
			}
			if !known && e.loaderArgumentMayAbort(functionName, reader, args[index]) {
				opaque()
				return true
			}
		}
		return true
	}
	return false
}
