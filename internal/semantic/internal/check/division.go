package check

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *Checker) checkLiteralDivision(source model.SourceFile, statement model.StatementID, record model.StatementRecord, at model.Location, command string) {
	if a.legacyWinAPIGraphicsGuard(command) {
		return
	}
	if !strings.ContainsAny(source.IR.Text(record.Text), "/%") {
		return
	}
	if record.Flags&model.StatementEvaluatedParsed == 0 {
		return
	}
	detail, ok := source.IR.StatementDetail(record.Detail)
	if !ok {
		return
	}
	if command == "FOR" {
		operands := source.IR.Operands(detail.Operands)
		if len(operands) > 0 {
			reader, id, parsed := a.evaluatedExpression(source.IR, operands[0])
			if parsed {
				if target, found := reader.Expr(id); found && target.Kind == model.ExprArray && a.literalArrayReductionFails(reader, target, -1) == arrayReductionFailed {
					literalSelectors := true
					for _, selector := range reader.ExprArgs(target) {
						value, known := reader.Expr(selector)
						if known && value.Kind == model.ExprUnary && (reader.Symbol(value.Symbol()) == "-" || reader.Symbol(value.Symbol()) == "+") {
							value, known = reader.Expr(value.Left)
						}
						if !known || value.Kind != model.ExprInteger {
							literalSelectors = false
							break
						}
					}
					if literalSelectors {
						return
					}
				}
			}
		}
	}
	if command == "POWER" && a.powerDivisionTypeRejected(source.IR, detail) {
		return
	}
	assignment, hasAssignment := source.IR.Assignment(detail.Assignment)
	if hasAssignment && a.checkBatchAssignmentConstruction(source, statement, assignment, at) {
		return
	}
	stringValue := hasAssignment && a.plainStringAssignment(source.IR, assignment)
	input := inputDivisionKind(command)
	if (timedInputDivision(command) || input == numericInputDivision) && strings.ContainsAny(source.IR.Text(record.Text), "/%") && a.inputInvalidArguments(source.StatementAt(statement).Operands, command) {
		return
	}
	if input != noInputDivision && (!contracts.InputCommandAvailable(command, a.config.Engine) ||
		(a.config.Engine == "" || a.config.Engine == "common") && !contracts.InputCommandAvailable(command, "emuera-1824")) {
		return
	}
	if input == stringInputDivision && a.stringInputDivisionRisk(source.StatementAt(statement).Operands) {
		for _, candidate := range contracts.CheckLiteralDivision(at, true) {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{Statement: statement, Candidate: candidate, OnConstruction: true})
		}
		return
	}
	var guardedOperands map[model.TextRef]bool
	guardedOperandsKnown := false
	evaluated := source.IR.Operands(detail.Evaluated)
	if target, ok := source.IR.FormTarget(detail.FormTarget); ok && target.Complete {
		parts := formDivisionOperands(source.IR, target)
		if len(parts) != 0 {
			evaluated = append(parts, evaluated...)
		}
	}
	operands := evaluated
	if detail.Construction.Count != 0 {
		operands = append(append([]model.OperandRecord(nil), evaluated...), source.IR.Operands(detail.Construction)...)
	}
	for index, operand := range operands {
		if hasAssignment && !stringValue && model.PlainStringContainsOperand(source.IR.Text(record.Text), record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
			continue
		}
		runtime, construction := a.commandDivisionPolicy(source.IR, detail, command, operand)
		if index >= len(evaluated) {
			runtime = false
		}
		if !runtime && !construction {
			continue
		}
		lazyInput := false
		if input != noInputDivision {
			index := inputDivisionOperandIndex(source.IR, record, operand)
			if index < 0 || input == stringInputDivision && (index == 0 || a.config.Engine != "emuera-em" || index >= 2) || input == numericInputDivision && a.config.Engine != "emuera-1824" && index >= 2 {
				continue
			}
			lazyInput = a.config.Engine != "emuera-1824"
			if lazyInput && a.config.AnalysisLevel == "light" {
				continue
			}
		}
		if stringValue && sameAssignmentOperand(source.IR, operand, assignment.Value) {
			continue
		}
		if !strings.ContainsAny(source.IR.Text(operand.Text), "/%") {
			if printValueConstruction(command) || callValueConstruction(command) {
				reader, id, ok := a.commandDivisionExpression(source.IR, detail, command, operand)
				if ok && reductionPrefixBlockedInPhase(reader, id, a.resolveIntegerCall, a.builtinSpec, true, a.literalArrayReductionFails) {
					return
				}
			}
			continue
		}
		if !guardedOperandsKnown {
			guardedOperands = a.legacyGuardedGraphicsOperands(source.IR, detail)
			guardedOperandsKnown = true
		}
		if guardedOperands[operand.Text] {
			continue
		}
		reader, id, ok := a.commandDivisionExpression(source.IR, detail, command, operand)
		guarded := func(name string) bool { return a.legacyWinAPIGraphicsGuard(name) }
		if ok && !a.invalidDivisionConstruction(reader, id) {
			risk := runtime && literalDivisionRiskInPhase(reader, id, a.resolveIntegerCall, a.builtinSpec, guarded, construction && !lazyInput, a.literalArrayReductionFails)
			selectorRisk := construction && !lazyInput && a.literalDivisionRestructuringRisk(reader, id, guarded, false)
			constructionRisk := selectorRisk || construction && !lazyInput && a.literalDivisionRestructuringRisk(reader, id, guarded, true)
			if !runtime {
				risk = constructionRisk
			}
			if !risk && !selectorRisk {
				if construction && reductionPrefixBlockedInPhase(reader, id, a.resolveIntegerCall, a.builtinSpec, true, a.literalArrayReductionFails) {
					return
				}
				continue
			}
			if hasAssignment && a.invalidDivisionAssignment(source.IR, record, detail, assignment, stringValue) {
				return
			}
			for _, candidate := range contracts.CheckLiteralDivision(at, true) {
				check := model.RuntimeDiagnostic{Statement: statement, Candidate: candidate, OnConstruction: constructionRisk}
				if constructionRisk {
					check.ConstructionOperand = operand.Text
				}
				a.result.RuntimeChecks = append(a.result.RuntimeChecks, check)
			}
			return
		}
	}
	if hasAssignment {
		if risk, constructionRisk, _ := a.assignmentTargetDivision(source.IR, record, detail, assignment); risk && !a.invalidDivisionAssignment(source.IR, record, detail, assignment, stringValue) {
			for _, candidate := range contracts.CheckLiteralDivision(at, true) {
				a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{Statement: statement, Candidate: candidate, OnConstruction: constructionRisk})
			}
		}
	}
}

func callValueConstruction(command string) bool {
	if model.IsStaticCall(command) {
		return true
	}
	switch command {
	case "CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	}
	return false
}

func printValueConstruction(command string) bool {
	command = strings.TrimPrefix(command, "DEBUG")
	rest, ok := strings.CutPrefix(command, "PRINT")
	if !ok {
		return false
	}
	rest, _ = strings.CutPrefix(rest, "SINGLE")
	rest, ok = strings.CutPrefix(rest, "V")
	return ok && strings.IndexFunc(rest, func(r rune) bool {
		return !strings.ContainsRune("KDLWN", r)
	}) < 0
}

func timedInputDivision(command string) bool {
	switch command {
	case "TINPUT", "TONEINPUT", "TINPUTS", "TONEINPUTS":
		return true
	default:
		return false
	}
}

func (a *Checker) inputInvalidArguments(source, command string) bool {
	timed := timedInputDivision(command)
	limit, minimum := 0, 0
	if timed {
		limit, minimum = 6, 2
		if a.config.Engine == "emuera-1824" {
			limit = 4
		}
	} else if a.config.Engine == "emuera-1824" {
		limit = 1
	} else {
		limit = int(^uint(0) >> 1)
	}
	policy, ok := a.inputSyntaxPolicy(source)
	if !ok {
		return true
	}
	cursor := model.NewTopLevelCursor(source)
	count := 0
	store := model.NewExprStore()
	context := divisionExpressionContext{analyzer: a, reader: &store, kinds: make(map[model.ExprID]literalDivisionExpressionType)}
	for {
		value, _, end, ok := cursor.Next()
		if !ok {
			break
		}
		if strings.TrimSpace(value) == "" {
			if end == len(source) {
				break
			}
			if timed && count < limit || !timed && count == 0 && a.config.Engine != "emuera-em" {
				return true
			}
		} else {
			id, parsed := model.ParseExpressionWithPolicy(&store, value, policy)
			if !parsed {
				return true
			}
			kind := context.kind(id)
			if kind == literalDivisionUnknown || kind == literalDivisionInvalid {
				return true
			}
			for nestedID, nested := range context.kinds {
				if nested == literalDivisionUnknown || nested == literalDivisionInvalid {
					return true
				}
				if node, found := store.Expr(nestedID); found && node.Kind == model.ExprString && node.FormattedDynamic() {
					return true
				}
			}
			if count < limit {
				want := literalDivisionInteger
				if timed && (count == 3 || count == 1 && (command == "TINPUTS" || command == "TONEINPUTS")) {
					want = literalDivisionString
				}
				if kind != want {
					return true
				}
			}
		}
		count++
	}
	return count < minimum
}

type inputDivision uint8

const (
	noInputDivision inputDivision = iota
	numericInputDivision
	stringInputDivision
)

func inputDivisionKind(command string) inputDivision {
	switch command {
	case "INPUT", "ONEINPUT", "BINPUT", "ONEBINPUT":
		return numericInputDivision
	case "INPUTS", "ONEINPUTS", "BINPUTS", "ONEBINPUTS":
		return stringInputDivision
	default:
		return noInputDivision
	}
}

func inputDivisionOperandIndex(reader model.IRReader, record model.StatementRecord, operand model.OperandRecord) int {
	if operand.Text.Store != record.Text.Store {
		return -1
	}
	text := reader.Text(record.Text)
	end := uint64(record.OperandStart) + uint64(record.OperandLen)
	if end > uint64(len(text)) {
		return -1
	}
	start := int64(operand.Text.Offset) - int64(record.Text.Offset) - int64(record.OperandStart)
	finish := start + int64(operand.Text.Length)
	cursor := model.NewTopLevelCursor(text[record.OperandStart:end])
	for index := 0; ; index++ {
		_, left, right, ok := cursor.Next()
		if !ok {
			return -1
		}
		if start >= int64(left) && finish <= int64(right) {
			return index
		}
	}
}

func (a *Checker) stringInputDivisionRisk(operands string) bool {
	cursor := model.NewTopLevelCursor(operands)
	first, _, _, ok := cursor.Next()
	if !ok {
		return false
	}
	if a.config.Engine == "emuera-1824" {
		return a.formattedInputDivisionRisk(operands)
	}
	if !a.formattedInputDivisionRisk(first) {
		return false
	}
	return a.config.Engine == "emuera-em" || a.formattedInputDivisionRisk(operands)
}

func (a *Checker) formattedInputDivisionRisk(source string) bool {
	if !strings.ContainsAny(source, "/%") || strings.Contains(source, `\@`) || formattedInputHasStringInterpolation(source) {
		return false
	}
	policy, ok := a.inputSyntaxPolicy(source)
	if !ok {
		return false
	}
	var expressions []string
	model.WalkFormattedBodyExpressions(source, policy, func(value string) {
		expressions = append(expressions, value)
	})
	if len(expressions) == 0 {
		return false
	}
	store := model.NewExprStore()
	if _, ok := model.ParseExpressionWithPolicy(&store, `@"`+source+`"`, policy); !ok {
		return false
	}
	fault := false
	for _, expression := range expressions {
		a.expressions.Reset()
		id, ok := model.ParseExpressionWithPolicy(&a.expressions, expression, policy)
		if !ok || !a.formattedInputConstructionValid(&a.expressions, id) || a.invalidDivisionConstruction(&a.expressions, id) {
			return false
		}
		if a.literalDivisionRestructuringRisk(&a.expressions, id, nil, true) {
			fault = true
			continue
		}
		if !a.formattedInputConstantSafe(&a.expressions, id) {
			return false
		}
	}
	return fault
}

func (a *Checker) inputSyntaxPolicy(source string) (model.SyntaxPolicy, bool) {
	settings := a.loader.Runtime
	if settings.Loaded && !settings.SystemAllowFullSpace.Known() && strings.ContainsRune(source, '\u3000') {
		return model.SyntaxPolicy{}, false
	}
	policy := model.SyntaxPolicy{
		AllowFullWidthSpace:  settings.SystemAllowFullSpace != model.TriDisabled,
		CaseSensitive:        settings.IgnoreCase == model.TriDisabled,
		CommandCaseSensitive: settings.FunctionCaseSensitive(),
		Debug:                a.config.Debug,
	}
	switch a.config.Engine {
	case "emuera-em":
		policy.Markers = model.SourceMarkersModern
	case "emuera-1824":
		policy.Markers = model.SourceMarkersLegacy
	case "", "common":
		policy.Markers = model.SourceMarkersCommon
	}
	if model.SourceHasAmbiguousMarkers(source, policy) {
		return model.SyntaxPolicy{}, false
	}
	return policy, true
}

func (a *Checker) formattedInputConstructionValid(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	valid := func(child model.ExprID) bool { return a.formattedInputConstructionValid(reader, child) }
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprUnary:
		switch reader.Symbol(node.Symbol()) {
		case "+", "-", "!", "~":
			return valid(node.Left)
		}
	case model.ExprBinary:
		return valid(node.Left) && valid(node.Right)
	case model.ExprConditional:
		return valid(node.Left) && valid(node.Right) && valid(node.Third)
	case model.ExprCall:
		spec, known := a.builtinSpec(reader.Symbol(node.Symbol()))
		if !known || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || spec.MethodContractForEngine(a.config.Engine) == nil {
			return false
		}
		for _, argument := range reader.ExprArgs(node) {
			if argument != 0 && !valid(argument) {
				return false
			}
		}
		return true
	}
	return false
}

func (a *Checker) formattedInputConstantSafe(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
	case model.ExprUnary:
		if !a.formattedInputConstantSafe(reader, node.Left) {
			return false
		}
	case model.ExprBinary:
		if !a.formattedInputConstantSafe(reader, node.Left) || !a.formattedInputConstantSafe(reader, node.Right) {
			return false
		}
	case model.ExprConditional:
		if !a.formattedInputConstantSafe(reader, node.Left) || !a.formattedInputConstantSafe(reader, node.Right) || !a.formattedInputConstantSafe(reader, node.Third) {
			return false
		}
	default:
		return false
	}
	value := expr.EvaluateID(reader, id, nil, Key, a.resolveIntegerCall)
	return value.Known && value.Fault == ""
}

func formattedInputHasStringInterpolation(source string) bool {
	depth := 0
	quoted := false
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '\\':
			i++
		case '"':
			if depth > 0 {
				quoted = !quoted
			}
		case '{':
			if !quoted {
				depth++
			}
		case '}':
			if !quoted && depth > 0 {
				depth--
			}
		case '%':
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

func (a *Checker) invalidDivisionAssignment(reader model.IRReader, record model.StatementRecord, detail model.StatementDetail, assignment model.AssignmentRecord, stringValue bool) bool {
	if _, _, invalid := a.assignmentTargetDivision(reader, record, detail, assignment); invalid {
		return true
	}
	for _, operand := range reader.Operands(detail.Evaluated) {
		if sameAssignmentOperand(reader, operand, assignment.Target) || stringValue && sameAssignmentOperand(reader, operand, assignment.Value) {
			continue
		}
		if !stringValue && model.PlainStringContainsOperand(reader.Text(record.Text), record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
			continue
		}
		expressions, id, parsed := a.evaluatedExpression(reader, operand)
		if parsed && a.invalidDivisionConstruction(expressions, id) {
			return true
		}
	}
	return false
}

func (a *Checker) legacyGuardedGraphicsOperands(reader model.IRReader, detail model.StatementDetail) map[model.TextRef]bool {
	var guarded map[model.TextRef]bool
	for _, call := range reader.ExpressionCalls(detail.Calls) {
		name := reader.Symbol(call.Target)
		spec, ok := a.builtinSpec(name)
		if !ok || spec.Kind&contracts.BuiltinMethod == 0 || !a.legacyWinAPIGraphicsGuard(name) {
			continue
		}
		for _, argument := range reader.Operands(call.Arguments) {
			if guarded == nil {
				guarded = make(map[model.TextRef]bool)
			}
			guarded[argument.Text] = true
		}
	}
	return guarded
}

func (a *Checker) plainStringAssignment(reader model.IRReader, assignment model.AssignmentRecord) bool {
	if reader.Symbol(assignment.Operator) != "=" {
		return false
	}
	target, ok := reader.Operand(assignment.Target)
	if !ok {
		return false
	}
	name := a.names.VariableReference(reader.Symbol(operandSymbol(reader, target)))
	if name == "" {
		return false
	}
	declaration, known := a.variable(name)
	if known {
		return declaration.String
	}
	if binding := a.predeclaredLocal(name); binding.known {
		return binding.string
	}
	systemDeclaration, _, known := contracts.SystemVariableDeclaration(a.names.Variable(name))
	return known && systemDeclaration.String
}

func sameAssignmentOperand(reader model.IRReader, operand model.OperandRecord, value model.OperandID) bool {
	expected, ok := reader.Operand(value)
	return ok && operand.Text == expected.Text
}

func (a *Checker) assignmentTargetDivision(
	reader model.IRReader,
	record model.StatementRecord,
	detail model.StatementDetail,
	assignment model.AssignmentRecord,
) (risk, constructionRisk, invalid bool) {
	target, ok := reader.Operand(assignment.Target)
	if !ok {
		return false, false, false
	}
	start := int64(target.Text.Offset) - int64(record.Text.Offset)
	end := start + int64(target.Text.Length)
	if start < 0 || end < start {
		return false, false, false
	}
	for _, use := range reader.IndexUses(detail.Indexes) {
		if !use.Complete() || int64(use.Offset) < start || int64(use.Offset)+int64(use.Length) > end {
			continue
		}
		if a.invalidDivisionConstruction(reader, use.Expression) {
			return false, false, true
		}
		selectorRisk := a.literalDivisionRestructuringRisk(reader, use.Expression, nil, false)
		useRisk := selectorRisk || literalDivisionRisk(reader, use.Expression, a.resolveIntegerCall, a.builtinSpec, nil, a.literalArrayReductionFails)
		risk = risk || useRisk
		constructionRisk = constructionRisk || useRisk && (selectorRisk || a.literalDivisionRestructuringRisk(reader, use.Expression, nil, true))
	}
	return risk, constructionRisk, false
}

func (a *Checker) evaluatedExpression(reader model.IRReader, operand model.OperandRecord) (expr.Reader, model.ExprID, bool) {
	if operand.Parsed() {
		return reader, operand.Expr, true
	}
	a.expressions.Reset()
	id, ok := model.ParseExpression(&a.expressions, reader.Text(operand.Text))
	return &a.expressions, id, ok
}

type builtinSpecResolver func(string) (contracts.BuiltinSpec, bool)

func literalDivisionRisk(reader expr.Reader, id model.ExprID, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, arrayFailure arrayReductionFailure) bool {
	return literalDivisionRiskInPhase(reader, id, resolve, resolveSpec, guarded, true, arrayFailure)
}

func literalDivisionRiskInPhase(reader expr.Reader, id model.ExprID, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, restructure bool, arrayFailure arrayReductionFailure) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprUnary:
		return literalDivisionRiskInPhase(reader, node.Left, resolve, resolveSpec, guarded, restructure, arrayFailure)
	case model.ExprArray:
		for i, child := range reader.ExprArgs(node) {
			if literalDivisionRiskInPhase(reader, child, resolve, resolveSpec, guarded, restructure, arrayFailure) {
				return true
			}
			if reductionPrefixBlockedInPhase(reader, child, resolve, resolveSpec, restructure, arrayFailure) || restructure && arrayFailure != nil && arrayFailure(reader, node, i) != arrayReductionComplete {
				return false
			}
		}
		return false
	case model.ExprConditional:
		return literalDivisionConditionalRiskWith(reader, node, resolve, resolveSpec, guarded, restructure, arrayFailure)
	case model.ExprCall:
		return literalDivisionCallRiskWith(reader, node, resolve, resolveSpec, guarded, restructure, arrayFailure)
	case model.ExprBinary:
		return literalDivisionBinaryRiskWith(reader, node, resolve, resolveSpec, guarded, restructure, arrayFailure)
	}
	return false
}

func literalDivisionChildrenWith(reader expr.Reader, ids []model.ExprID, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, restructure bool, arrayFailure arrayReductionFailure) bool {
	for _, child := range ids {
		if literalDivisionRiskInPhase(reader, child, resolve, resolveSpec, guarded, restructure, arrayFailure) {
			return true
		}
		if reductionPrefixBlockedInPhase(reader, child, resolve, resolveSpec, restructure, arrayFailure) {
			return false
		}
	}
	return false
}

func literalDivisionConditionalRiskWith(reader expr.Reader, node model.ExprNode, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, restructure bool, arrayFailure arrayReductionFailure) bool {
	if literalDivisionRiskInPhase(reader, node.Left, resolve, resolveSpec, guarded, restructure, arrayFailure) {
		return true
	}
	if condition, known := evalReaderIntegerWithResolver(reader, node.Left, nil, Key, resolve); known {
		if condition != 0 {
			return literalDivisionRiskInPhase(reader, node.Right, resolve, resolveSpec, guarded, restructure, arrayFailure)
		}
		return literalDivisionRiskInPhase(reader, node.Third, resolve, resolveSpec, guarded, restructure, arrayFailure)
	}
	return literalDivisionRiskInPhase(reader, node.Right, resolve, resolveSpec, guarded, restructure, arrayFailure) && literalDivisionRiskInPhase(reader, node.Third, resolve, resolveSpec, guarded, restructure, arrayFailure)
}

func literalDivisionCallRiskWith(reader expr.Reader, node model.ExprNode, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, restructure bool, arrayFailure arrayReductionFailure) bool {
	args := reader.ExprArgs(node)
	name := reader.Symbol(node.Symbol())
	spec, exists := divisionBuiltinSpec(name, resolveSpec)
	if exists && spec.Kind&contracts.BuiltinMethod != 0 && guarded != nil && guarded(name) {
		return false
	}
	if exists {
		if spec.Name == "GETNUM" || spec.Name == "ERDNAME" {
			if len(args) > 1 {
				if !restructure && len(args) > 2 {
					if literalDivisionRiskInPhase(reader, args[2], resolve, resolveSpec, guarded, false, arrayFailure) {
						return true
					}
					if reductionPrefixBlockedInPhase(reader, args[2], resolve, resolveSpec, false, arrayFailure) {
						return false
					}
					return literalDivisionRiskInPhase(reader, args[1], resolve, resolveSpec, guarded, false, arrayFailure)
				}
				if literalDivisionRiskInPhase(reader, args[1], resolve, resolveSpec, guarded, restructure, arrayFailure) {
					return true
				}
				if reductionPrefixBlockedInPhase(reader, args[1], resolve, resolveSpec, restructure, arrayFailure) {
					return false
				}
				return literalDivisionChildrenWith(reader, args[2:], resolve, resolveSpec, guarded, false, arrayFailure)
			}
			return false
		} else if spec.HasEagerPrefix {
			args = args[:min(literalDivisionEagerCountWith(reader, args, spec, resolve), len(args))]
		}
	}
	return literalDivisionChildrenWith(reader, args, resolve, resolveSpec, guarded, restructure, arrayFailure)
}

func literalDivisionEagerCountWith(reader expr.Reader, args []model.ExprID, spec contracts.BuiltinSpec, resolve expr.Resolver) int {
	count := spec.EagerArguments
	if len(args) == 0 {
		return count
	}
	first, known := evalReaderIntegerWithResolver(reader, args[0], nil, Key, resolve)
	if !known {
		return count
	}
	switch Key(spec.Name) {
	case "GCLEAR":
		if first >= 0 && int64(first) <= math.MaxInt32 {
			return 2
		}
	case "CBGSETBUTTONSPRITE":
		if first >= 0 && first <= 0xffffff {
			return 6
		}
	}
	return count
}

func literalDivisionBinaryRiskWith(reader expr.Reader, node model.ExprNode, resolve expr.Resolver, resolveSpec builtinSpecResolver, guarded func(string) bool, restructure bool, arrayFailure arrayReductionFailure) bool {
	op := reader.Symbol(node.Symbol())
	if !restructure && contracts.BinaryFor(op).DivisorFirst {
		if literalDivisionRiskInPhase(reader, node.Right, resolve, resolveSpec, guarded, false, arrayFailure) {
			return true
		}
		if reductionPrefixBlockedInPhase(reader, node.Right, resolve, resolveSpec, false, arrayFailure) {
			return false
		}
		if divisor, known := evalReaderIntegerWithResolver(reader, node.Right, nil, Key, resolve); known && divisor == 0 {
			return true
		}
		return literalDivisionRiskInPhase(reader, node.Left, resolve, resolveSpec, guarded, false, arrayFailure)
	}
	if literalDivisionRiskInPhase(reader, node.Left, resolve, resolveSpec, guarded, restructure, arrayFailure) {
		return true
	}
	if reductionPrefixBlockedInPhase(reader, node.Left, resolve, resolveSpec, restructure, arrayFailure) {
		return false
	}
	if literalDivisionShortCircuitsWith(reader, node.Left, op, resolve) {
		return false
	}
	if contracts.BinaryFor(op).Lazy {
		if _, known := evalReaderIntegerWithResolver(reader, node.Left, nil, Key, resolve); !known {
			return false
		}
	}
	if literalDivisionRiskInPhase(reader, node.Right, resolve, resolveSpec, guarded, restructure, arrayFailure) {
		return true
	}
	if op != "/" && op != "%" {
		return false
	}
	divisor, known := evalReaderIntegerWithResolver(reader, node.Right, nil, Key, resolve)
	return known && divisor == 0
}

type literalDivisionExpressionType uint8

const (
	literalDivisionUnknown literalDivisionExpressionType = iota
	literalDivisionInteger
	literalDivisionString
	literalDivisionInvalid
)

func literalDivisionNodeKind(reader expr.Reader, id model.ExprID, kind func(model.ExprID) literalDivisionExpressionType) literalDivisionExpressionType {
	node, ok := reader.Expr(id)
	if !ok {
		return literalDivisionUnknown
	}
	switch node.Kind {
	case model.ExprInteger:
		return literalDivisionInteger
	case model.ExprString:
		return literalDivisionString
	case model.ExprName:
		return literalDivisionUnknown
	case model.ExprArray, model.ExprCall:
		for _, child := range reader.ExprArgs(node) {
			if kind(child) == literalDivisionInvalid {
				return literalDivisionInvalid
			}
		}
		return literalDivisionUnknown
	case model.ExprUnary:
		child := kind(node.Left)
		if child == literalDivisionString || child == literalDivisionInvalid {
			return literalDivisionInvalid
		}
		return literalDivisionInteger
	case model.ExprBinary:
		left := kind(node.Left)
		right := kind(node.Right)
		if left == literalDivisionInvalid || right == literalDivisionInvalid {
			return literalDivisionInvalid
		}
		if left == literalDivisionUnknown || right == literalDivisionUnknown {
			switch reader.Symbol(node.Symbol()) {
			case "+":
				if left != literalDivisionUnknown {
					return left
				}
				if right != literalDivisionUnknown {
					return right
				}
			case "*":
				if left == literalDivisionString || right == literalDivisionString {
					return literalDivisionString
				}
			case "==", "!=", "<>", "<", "<=", ">", ">=":
				return literalDivisionInteger
			default:
				if left == literalDivisionString || right == literalDivisionString {
					return literalDivisionInvalid
				}
				return literalDivisionInteger
			}
			return literalDivisionUnknown
		}
		switch reader.Symbol(node.Symbol()) {
		case "+":
			if left == right {
				return left
			}
		case "*":
			if left == literalDivisionInteger && right == literalDivisionInteger {
				return literalDivisionInteger
			}
			if left == literalDivisionInteger && right == literalDivisionString || left == literalDivisionString && right == literalDivisionInteger {
				return literalDivisionString
			}
		case "==", "!=", "<>", "<", "<=", ">", ">=":
			if left == right {
				return literalDivisionInteger
			}
		default:
			if left == literalDivisionInteger && right == literalDivisionInteger {
				return literalDivisionInteger
			}
		}
		return literalDivisionInvalid
	case model.ExprConditional:
		condition := kind(node.Left)
		whenTrue := kind(node.Right)
		whenFalse := kind(node.Third)
		if condition == literalDivisionInvalid || whenTrue == literalDivisionInvalid || whenFalse == literalDivisionInvalid {
			return literalDivisionInvalid
		}
		if condition != literalDivisionUnknown && condition != literalDivisionInteger {
			return literalDivisionInvalid
		}
		if whenTrue == whenFalse {
			return whenTrue
		}
		if whenTrue != literalDivisionUnknown && whenFalse != literalDivisionUnknown {
			return literalDivisionInvalid
		}
		if whenTrue != literalDivisionUnknown {
			return whenTrue
		}
		if whenFalse != literalDivisionUnknown {
			return whenFalse
		}
	}
	return literalDivisionUnknown
}

func literalDivisionShortCircuitsWith(reader expr.Reader, leftID model.ExprID, op string, resolve expr.Resolver) bool {
	left, known := evalReaderIntegerWithResolver(reader, leftID, nil, Key, resolve)
	_, skipped := contracts.ShortCircuit(op, left, known)
	return skipped
}

func evalReaderIntegerWithResolver(reader expr.Reader, id model.ExprID, constants map[string]int, normalize func(string) string, resolve expr.Resolver) (int, bool) {
	result := expr.EvaluateID(reader, id, constants, normalize, resolve)
	return result.Value, result.Known
}

func divisionBuiltinSpec(name string, resolve builtinSpecResolver) (contracts.BuiltinSpec, bool) {
	if resolve != nil {
		return resolve(name)
	}
	return contracts.BuiltinView(name)
}
