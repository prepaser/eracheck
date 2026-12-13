package analysis

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (a *projectAnalyzer) expressionReferences(
	source model.SourceFile,
	statementID model.StatementID,
	record model.StatementRecord,
	statement model.Statement,
	at model.Location,
) {
	detail, ok := source.IR.StatementDetail(record.Detail)
	if !ok {
		detail = model.StatementDetail{}
	}
	assignment, hasAssignment := source.IR.Assignment(detail.Assignment)
	flowReference, certainReference, skip := a.expressionReferenceFlow(source.IR, assignment, hasAssignment, statement)
	if skip {
		return
	}
	if !hasAssignment {
		a.methodStatementReference(source, statementID, record, statement, detail.Operands, at)
	}
	if statement.Command == "FUNC" {
		return
	}
	calls := source.IR.ExpressionCalls(detail.Calls)
	if len(calls) == 0 {
		return
	}
	var deferred, blocked []model.TextRef
	if a.config.Engine != "emuera-1824" {
		addReplace := func(arguments []model.TextRef) {
			deferred = append(deferred, arguments[:min(3, len(arguments))]...)
			if len(arguments) < 3 || len(arguments) > 4 {
				return
			}
			mode, known := 0, len(arguments) == 3
			if len(arguments) == 4 {
				mode, known = model.ParseIntLiteral(strings.TrimSpace(source.IR.Text(arguments[3])))
				mode = int(int32(mode))
			}
			pattern, patternKnown := expr.StringLiteral(source.IR.Text(arguments[1]))
			if known && (mode == 1 || mode != 2 && patternKnown && literal.RegexInvalid(pattern)) {
				blocked = append(blocked, arguments[2])
			}
		}
		if Key(statement.Command) == "REPLACE" {
			spec, known := a.builtinSpec(statement.Command)
			if known && spec.Name == "REPLACE" {
				var arguments []model.TextRef
				cursor := model.NewTopLevelCursor(statement.Operands)
				for {
					_, start, end, ok := cursor.Next()
					if !ok {
						break
					}
					arguments = append(arguments, model.TextRef{Store: record.Text.Store, Offset: record.Text.Offset + record.OperandStart + uint32(start), Length: uint32(end - start)})
				}
				addReplace(arguments)
			}
		}
		for _, parent := range calls {
			if Key(source.IR.Symbol(parent.Target)) != "REPLACE" {
				continue
			}
			spec, known := a.builtinSpec(source.IR.Symbol(parent.Target))
			if !known || spec.Name != "REPLACE" {
				continue
			}
			operands := source.IR.Operands(parent.Arguments)
			arguments := make([]model.TextRef, len(operands))
			for i, operand := range operands {
				arguments[i] = operand.Text
			}
			addReplace(arguments)
		}
	}
	deferred = mergeExpressionSpans(deferred)
	blocked = mergeExpressionSpans(blocked)
	formTarget := expressionFormTarget(statement)
	cutoff, reductionCutoff := a.declarationReferenceFrontier(source.IR, record, statement, at)
	faultStart, faultCalls := a.declarationConstructionFrontier(source.IR, record, statement, at)
	reachedCalls := 0
	for i, call := range calls {
		if formTarget != "" && Key(source.IR.Symbol(call.Target)) == formTarget {
			continue
		}
		position := -1
		if call.Text.Store == record.Text.Store && call.Text.Offset >= record.Text.Offset {
			position = int(call.Text.Offset - record.Text.Offset)
		}
		if cutoff >= 0 && position >= cutoff {
			continue
		}
		if faultStart >= 0 && position >= faultStart {
			reachedCalls++
			if !slices.Contains(faultCalls, reachedCalls) {
				continue
			}
		}
		a.appendExpressionCall(source.IR, statementID, uint32(i+1), call, at, flowReference, certainReference)
		reference := &a.result.Expressions[len(a.result.Expressions)-1]
		reference.DeferredFormatted = contracts.FormattedArguments(statement.Command) || call.Excluded && (strings.Contains(statement.Text, `\@`) || strings.Contains(statement.Text, `@"`))
		reference.DeferredConstruction = expressionWithinSpans(deferred, call.Text)
		reference.BlockedByParent = expressionWithinSpans(blocked, call.Text)
		if statement.Kind == model.StatementDirective {
			if _, ok := readDeclaration(source.IR, record); ok {
				if a.loadingExpressionSites == nil {
					a.loadingExpressionSites = make(map[semanticExpressionSite]bool)
				}
				a.loadingExpressionSites[semanticExpressionSite{statement: statementID, site: uint32(i + 1)}] = true
				if spec, ok := contracts.BuiltinView(a.names.Function(source.IR.Symbol(call.Target))); ok && !spec.Foldable {
					a.metadataIgnoredSites[semanticExpressionSite{statement: statementID, site: uint32(i + 1)}] = true
				}
			}
		}
		if reductionCutoff >= 0 && position >= reductionCutoff || faultStart >= 0 && position >= faultStart {
			a.metadataIgnoredSites[semanticExpressionSite{statement: statementID, site: uint32(i + 1)}] = true
			reference := &a.result.Expressions[len(a.result.Expressions)-1]
			reference.Excluded = true
			reference.Flow = false
		}
	}
}

func mergeExpressionSpans(spans []model.TextRef) []model.TextRef {
	slices.SortFunc(spans, func(left, right model.TextRef) int {
		if left.Store != right.Store {
			return cmp.Compare(left.Store, right.Store)
		}
		return cmp.Compare(left.Offset, right.Offset)
	})
	merged := spans[:0]
	for _, span := range spans {
		if span.Length == 0 {
			continue
		}
		if len(merged) != 0 {
			previous := &merged[len(merged)-1]
			if previous.Store == span.Store && uint64(span.Offset) < uint64(previous.Offset)+uint64(previous.Length) {
				end := max(uint64(previous.Offset)+uint64(previous.Length), uint64(span.Offset)+uint64(span.Length))
				previous.Length = uint32(end - uint64(previous.Offset))
				continue
			}
		}
		merged = append(merged, span)
	}
	return merged
}

func expressionWithinSpans(spans []model.TextRef, expression model.TextRef) bool {
	if expression.Length == 0 {
		return false
	}
	index := sort.Search(len(spans), func(i int) bool {
		return spans[i].Store > expression.Store || spans[i].Store == expression.Store && spans[i].Offset > expression.Offset
	})
	return index > 0 && containedCallSpan(spans[index-1], expression)
}

func (a *projectAnalyzer) declarationConstructionFrontier(reader model.IRReader, record model.StatementRecord, statement model.Statement, at model.Location) (int, []int) {
	outcome, ok := a.declarationOutcomes[at]
	if !ok || !outcome.ConstructionFailed {
		return -1, nil
	}
	d, ok := readDeclaration(reader, record)
	if !ok {
		return -1, nil
	}
	if localSizeDeclaration(d.Command) {
		return strings.Index(statement.Text, d.Size), outcome.ConstructionCheckedCalls
	}
	if !outcome.DimensionsComplete && outcome.DimensionsReached > 0 {
		start := strings.IndexByte(statement.Text, ',')
		if start < 0 {
			return -1, nil
		}
		start++
		for i := 0; i+1 < outcome.DimensionsReached; i++ {
			start += len(d.Dimension(i)) + 1
		}
		return start, outcome.ConstructionCheckedCalls
	}
	if d.HasInitializer && outcome.InitializersConstructed > 0 {
		start := strings.LastIndex(statement.Text, d.InitializerSource)
		if start < 0 {
			return -1, nil
		}
		for i := 0; i+1 < outcome.InitializersConstructed; i++ {
			start += len(d.Initializer(i)) + 1
		}
		return start, outcome.ConstructionCheckedCalls
	}
	return -1, nil
}

func (a *projectAnalyzer) declarationReferenceFrontier(reader model.IRReader, record model.StatementRecord, statement model.Statement, at model.Location) (int, int) {
	if statement.Kind != model.StatementDirective {
		return -1, -1
	}
	declaration, ok := readDeclaration(reader, record)
	if !ok {
		return -1, -1
	}
	if localSizeDeclaration(declaration.Command) && a.names.EventFunction(a.function) && strings.TrimSpace(declaration.Size) != "" {
		return 0, -1
	}
	if declaration.Ambiguous && !ambiguousDeclarationDispatch(declaration, statement.Text) {
		return 0, -1
	}
	if localSizeDeclaration(declaration.Command) {
		return -1, -1
	}
	outcome, ok := a.declarationOutcomes[at]
	if !ok {
		return 0, -1
	}
	if !outcome.DimensionsComplete {
		if outcome.DimensionsReached == 0 {
			return 0, -1
		}
		start := strings.IndexByte(statement.Text, ',')
		if start < 0 {
			return 0, -1
		}
		end := start + 1
		for i := 0; i < outcome.DimensionsReached; i++ {
			end += len(declaration.Dimension(i))
			if i+1 < outcome.DimensionsReached {
				end++
			}
		}
		return end, -1
	}
	if !declaration.HasInitializer || declaration.InitializerSource == "" {
		return -1, -1
	}
	start := strings.LastIndex(statement.Text, declaration.InitializerSource)
	if start < 0 {
		return -1, -1
	}
	end := func(count int) int {
		offset := start
		for i := 0; i < count; i++ {
			offset += len(declaration.Initializer(i))
			if i+1 < count {
				offset++
			}
		}
		return offset
	}
	if !outcome.InitializerComplete {
		return end(outcome.InitializersConstructed), start
	}
	if outcome.InitializersReduced < outcome.InitializersConstructed {
		return -1, end(outcome.InitializersReduced)
	}
	return -1, -1
}

func (a *projectAnalyzer) expressionReferenceFlow(reader model.IRReader, assignment model.AssignmentRecord, hasAssignment bool, statement model.Statement) (bool, bool, bool) {
	if !hasAssignment {
		return true, certainExpressionStatement(statement), false
	}
	target, ok := reader.Operand(assignment.Target)
	if !ok {
		return true, certainExpressionStatement(statement), false
	}
	argument := a.argument(reader.Text(target.Text))
	declaration, known := a.argumentDeclaration(argument)
	operator := reader.Symbol(assignment.Operator)
	stringAssignment := strings.HasPrefix(operator, "'")
	certain := known && declaration.String == stringAssignment
	if (!known || !declaration.String) && !a.unknownConditionalVariable(argument.Actual.Name) && !contracts.BuiltinVariableString(argument.Actual.Name) {
		return true, certain, false
	}
	formatted := operator == "=" && runtimeFormattedAssignment(statement.Text)
	if formatted && a.runtimeStringAssignmentDenied(argument, operator) {
		return true, certain, true
	}
	return strings.HasPrefix(operator, "'"), certain, operator == "=" && !formatted
}

func (a *projectAnalyzer) methodStatementReference(source model.SourceFile, statementID model.StatementID, record model.StatementRecord, statement model.Statement, operands model.OperandRange, at model.Location) {
	spec, ok := contracts.BuiltinView(statement.Command)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.Kind&contracts.BuiltinCommand != 0 {
		return
	}
	sources := semanticOperandSources(source, record, statement.Operands)
	if model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy()) == "" {
		sources = nil
	}
	if len(sources) > 0 && strings.HasSuffix(model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy()), ",") &&
		model.TrimSyntaxSpace(sources[len(sources)-1], model.DefaultSyntaxPolicy()) == "" {
		sources = sources[:len(sources)-1]
		if operands.Count > 0 {
			operands.Count--
		}
	}
	arguments := make([]model.Argument, len(sources))
	for i, value := range sources {
		arguments[i] = a.argument(value)
	}
	a.result.Expressions = append(a.result.Expressions, model.ExpressionReference{
		At: at, Statement: statementID, Owner: a.function,
		Target: statement.Command, Operands: operands, Arguments: arguments,
		Certain: true, Flow: true, FlowCertain: true,
	})
}

func expressionFormTarget(statement model.Statement) string {
	if !isFormCall(statement.Command) {
		return ""
	}
	trimmed := model.TrimSyntaxSpace(statement.Operands, model.DefaultSyntaxPolicy())
	if open := strings.IndexByte(trimmed, '('); open > 0 {
		return Key(model.TrimSyntaxSpace(trimmed[:open], model.DefaultSyntaxPolicy()))
	}
	return ""
}

func (a *projectAnalyzer) appendExpressionCall(reader model.IRReader, statementID model.StatementID, site uint32, call model.ExpressionCallRecord, at model.Location, flow, certain bool) {
	operands := reader.Operands(call.Arguments)
	arguments := make([]model.Argument, len(operands))
	for i, operand := range operands {
		arguments[i] = a.argument(reader.Text(operand.Text))
	}
	a.result.Expressions = append(a.result.Expressions, model.ExpressionReference{
		At: at, Statement: statementID, Site: site, Owner: a.function,
		Target: reader.Symbol(call.Target), Operands: call.Arguments, Arguments: arguments,
		Certain: true, Flow: flow, FlowCertain: certain,
		CallText: call.Text, Excluded: call.Excluded,
	})
}

func certainExpressionStatement(statement model.Statement) bool {
	switch statement.Command {
	case "IF", "ELSEIF", "SIF", "WHILE", "REPEAT", "SELECTCASE", "RETURNF", "FOR":
		return true
	}
	if isStaticCall(statement.Command) && statement.Target != "" {
		return true
	}
	command := statement.Command
	if strings.HasPrefix(command, "PRINT") || strings.HasPrefix(command, "DEBUGPRINT") ||
		contracts.FormattedArguments(command) {
		return true
	}
	switch command {
	case "CUSTOMDRAWLINE", "DATA", "DATALIST", "STRLEN", "STRLENU":
		return true
	}
	return false
}

func (a *projectAnalyzer) resolveExpressionReferences() {
	closed := strings.EqualFold(strings.TrimSpace(a.config.World), "closed") && a.sourcesComplete
	for i := range a.result.Expressions {
		reference := &a.result.Expressions[i]
		before := len(a.result.Candidates)
		a.resolveExpressionReference(reference, closed)
		for _, candidate := range a.result.Candidates[before:] {
			if candidate.Code != "ERA177" && !(candidate.Code == "ERA178" && (strings.Contains(candidate.Message, "has the wrong value type") || strings.Contains(candidate.Message, " arguments; "))) {
				continue
			}
			a.recordExpressionParseCandidate(reference.Statement, reference.CallText, candidate)
		}
	}
}

type expressionParseCandidate struct {
	span      model.TextRef
	candidate model.DiagnosticCandidate
}

func (a *projectAnalyzer) recordExpressionParseCandidate(statement model.StatementID, span model.TextRef, candidate model.DiagnosticCandidate) {
	if a.parseCallCandidates == nil {
		a.parseCallCandidates = make(map[model.StatementID][]expressionParseCandidate)
	}
	a.parseCallCandidates[statement] = append(a.parseCallCandidates[statement], expressionParseCandidate{span: span, candidate: candidate})
}

func (a *projectAnalyzer) refreshArguments() {
	for i := range a.result.Calls {
		for j := range a.result.Calls[i].Arguments {
			a.refreshQualifiedArgument(&a.result.Calls[i].Arguments[j], a.result.Calls[i].Owner)
		}
	}
	for i := range a.result.Expressions {
		for j := range a.result.Expressions[i].Arguments {
			a.refreshQualifiedArgument(&a.result.Expressions[i].Arguments[j], a.result.Expressions[i].Owner)
		}
	}
}

func (a *projectAnalyzer) refreshQualifiedArgument(argument *model.Argument, owner string) {
	if _, _, ok := splitQualifiedLocal(argument.Actual.Name); ok {
		*argument = a.argumentInFunction(argument.Source, owner)
	}
}

func (a *projectAnalyzer) argumentInFunction(source, owner string) model.Argument {
	function, locals, constants, known := a.functionScope(owner)
	if !known {
		return model.Argument{Source: source}
	}
	scoped := *a
	scoped.function, scoped.locals, scoped.constants = function, locals, constants
	return scoped.argument(source)
}

func (a *projectAnalyzer) resolveExpressionReference(reference *model.ExpressionReference, closed bool) {
	if !a.expressionOwnerResolved(reference) {
		return
	}
	if a.loadingExpressionSites[semanticExpressionSite{statement: reference.Statement, site: reference.Site}] {
		a.resolvingLoadingExpr = true
		defer func() { a.resolvingLoadingExpr = false }()
		if reference.Certain {
			a.resolveBuiltinExpression(reference, closed)
		}
		return
	}
	if index, ok := a.functionIndex(reference.Target); ok {
		function := a.result.Functions[index]
		if function.Definite && !function.Ambiguous && !function.Duplicate && !function.Expression && a.possibleBuiltinMethod(reference.Target) {
			name := a.names.Function(reference.Target)
			if a.customBuiltin(name) {
				reference.FlowCertain = false
				return
			}
			if !reference.Certain || !a.loaderNamesComplete() || !a.names.FunctionKnown() || a.symbols.IsAmbiguous(reference.Target) {
				reference.FlowCertain = false
				return
			}
			reference.BuiltinFallback = true
			if spec, ok := contracts.BuiltinView(name); ok && spec.MethodSupport == contracts.BuiltinConservative {
				return
			}
			a.resolveBuiltinExpression(reference, closed)
			return
		}
		a.resolveFunctionExpression(reference, function)
		return
	}
	if reference.Certain && !a.userFunctionMayBind(reference.Target) {
		a.resolveBuiltinExpression(reference, closed)
	}
}

func (a *projectAnalyzer) possibleBuiltinMethod(raw string) bool {
	name := a.names.Function(raw)
	if !a.names.FunctionKnown() {
		name = Key(raw)
		for candidate, enabled := range a.config.Builtins {
			if enabled && Key(candidate) == name {
				return true
			}
		}
	}
	if a.customBuiltin(name) {
		return true
	}
	spec, ok := contracts.BuiltinView(name)
	return ok && spec.Name == name && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinAvailable(spec, a.config.Engine)
}

func (a *projectAnalyzer) expressionOwnerResolved(reference *model.ExpressionReference) bool {
	if reference.Owner == "" {
		return true
	}
	index, ok := a.normalizedFunctionIndex(reference.Owner)
	if !ok {
		return false
	}
	function := a.result.Functions[index]
	return function.Definite && !function.Ambiguous || function.Header.Error != "" && !function.Duplicate &&
		function.At.File == reference.At.File && reference.Statement >= function.Range.Start && reference.Statement < function.Range.End
}

func (a *projectAnalyzer) resolveFunctionExpression(reference *model.ExpressionReference, function model.FunctionSymbol) {
	if !function.Definite || function.Ambiguous {
		return
	}
	if !function.Expression {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: reference.At, Code: "ERA102",
			Message: fmt.Sprintf("expression call cannot call command function %q", reference.Target),
		})
		return
	}
	signature := functionSignature(function.Header)
	if len(reference.Arguments) > len(signature.Names) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: reference.At, Code: "ERA139", Message: fmt.Sprintf(
				"expression call passes %d arguments to %q, which declares %d",
				len(reference.Arguments), function.Name, len(signature.Names),
			),
		})
	}
	a.resolveArgumentTypes(reference.Arguments)
	a.result.Candidates = append(a.result.Candidates,
		contracts.CheckRequiredArguments(reference.At, reference.Target, reference.Arguments, signature, a.allowOmittedArguments())...,
	)
	a.result.Candidates = append(a.result.Candidates,
		contracts.CheckRefArguments(reference.At, reference.Target, reference.Arguments, signature)...,
	)
	typeArguments := append([]model.Argument(nil), reference.Arguments...)
	for i := range typeArguments {
		typeArguments[i].Source = ""
	}
	a.result.Candidates = append(a.result.Candidates, contracts.CheckArgumentTypes(
		reference.At, reference.Target, typeArguments, signature, a.autoConvertArguments(), true,
	)...)
}

func (a *projectAnalyzer) resolveBuiltinExpression(reference *model.ExpressionReference, closed bool) {
	if !a.names.FunctionKnown() {
		return
	}
	name := a.names.Function(reference.Target)
	if name == Key(name) && contracts.DisabledReferenceMethod(name) && !a.customBuiltin(name) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: reference.At, Code: "ERA213",
			Message: fmt.Sprintf("expression method %q is disabled in the reference runtimes", reference.Target),
		})
		return
	}
	spec, exists := contracts.BuiltinView(name)
	if exists && spec.Name != name {
		exists = false
	}
	if exists && spec.Kind&contracts.BuiltinMethod != 0 && a.unavailableBuiltin(spec, name, contracts.BuiltinMethod) {
		a.result.Candidates = append(a.result.Candidates, unavailableBuiltinCandidate(reference.At, "expression method", reference.Target, a.config.Engine))
		return
	}
	enabled := a.customBuiltin(name) || exists && spec.Kind&contracts.BuiltinMethod != 0 &&
		spec.MethodSupport != contracts.BuiltinConservative && contracts.BuiltinAvailable(spec, a.config.Engine)
	if !enabled {
		if closed {
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: reference.At, Code: "ERA177",
				Message: fmt.Sprintf("undefined expression function %q", reference.Target),
			})
		}
		return
	}
	if !exists || spec.MethodSupport != contracts.BuiltinModeled {
		return
	}
	if !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return
	}
	a.resolveArgumentTypes(reference.Arguments)
	sources := make([]string, len(reference.Arguments))
	for i := range reference.Arguments {
		sources[i] = reference.Arguments[i].Source
	}
	if name == "DT_ROW_ADD" || name == "DT_ROW_SET" {
		checker := a.newMethodChecker()
		a.applyCheckReport(checker.Values(check.MethodInput{Reference: *reference, Spec: spec, Phase: contracts.ValidationParse}))
		return
	}
	contract := spec.MethodContractForEngine(a.config.Engine)
	countContracts := spec.CountContractsForEngine(a.config.Engine)
	issues, proceed, countOnly := contracts.CheckBuiltinMethodShape(reference.At, reference.Target, sources, contract, countContracts)
	a.result.Candidates = append(a.result.Candidates, issues...)
	if proceed {
		if countOnly {
			if countContract, ok := contracts.CountMethodContract(name, len(reference.Arguments)); ok {
				a.result.Candidates = append(a.result.Candidates, contracts.CheckBuiltinMethodTypes(
					reference.At, reference.Target, reference.Arguments, countContract, false,
				)...)
			}
		} else if contract != nil {
			a.result.Candidates = append(a.result.Candidates, contracts.CheckBuiltinMethodTypes(
				reference.At, reference.Target, reference.Arguments, *contract, name == "RAND",
			)...)
		}
	}
	if proceed {
		checker := a.newMethodChecker()
		phase := contracts.MethodValueValidationPhase(spec.Foldable && a.reducibleMethodArguments(*reference))
		if reference.DeferredConstruction {
			phase = contracts.ValidationExecute
		}
		if !reference.DeferredConstruction && a.resolvingLoadingExpr && spec.Foldable && a.reducibleMethodArguments(*reference) {
			phase = contracts.ValidationParse
		}
		if name == "GETBIT" && a.config.Engine == "emuera-1824" {
			phase = contracts.ValidationBuild
		}
		if phase == contracts.ValidationBuild && a.loader.Runtime.ReduceArgumentOnLoad == "YES" {
			phase = contracts.ValidationParse
		}
		if !reference.BlockedByParent || name == "GETBIT" && a.config.Engine == "emuera-1824" {
			before := len(a.result.Candidates)
			a.applyCheckReport(checker.Values(check.MethodInput{
				Reference: *reference, Spec: spec, Phase: phase,
				MetadataIgnored: a.metadataIgnoredSites[semanticExpressionSite{statement: reference.Statement, site: reference.Site}],
			}))
			if phase == contracts.ValidationParse && a.loader.Runtime.ReduceArgumentOnLoad == "YES" && !a.resolvingLoadingExpr && before < len(a.result.Candidates) {
				if a.loadConstructionCandidates == nil {
					a.loadConstructionCandidates = make(map[model.Location][]model.DiagnosticCandidate)
				}
				a.loadConstructionCandidates[reference.At] = append(a.loadConstructionCandidates[reference.At], a.result.Candidates[before:]...)
			}
		}
		a.applyCheckReport(checker.References(check.MethodInput{
			Reference: *reference, Spec: spec, Phase: a.validationPhase,
		}))
	}
}

func (a *projectAnalyzer) resolveArgumentTypes(arguments []model.Argument) {
	for i := range arguments {
		if !arguments[i].ValueKnown && arguments[i].Actual.Kind == model.ActualInvalid {
			arguments[i].ValueString, arguments[i].ValueKnown = a.argumentValueType(arguments[i].Source, true)
		}
	}
}

func expressionTypeDependsOnScope(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprName, model.ExprArray:
		return true
	case model.ExprUnary:
		return expressionTypeDependsOnScope(store, node.Left)
	case model.ExprBinary:
		return expressionTypeDependsOnScope(store, node.Left) || expressionTypeDependsOnScope(store, node.Right)
	case model.ExprConditional:
		return expressionTypeDependsOnScope(store, node.Left) ||
			expressionTypeDependsOnScope(store, node.Right) ||
			expressionTypeDependsOnScope(store, node.Third)
	}
	return false
}
