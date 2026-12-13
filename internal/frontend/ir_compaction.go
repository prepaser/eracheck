package frontend

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

type statementCompactContext struct {
	file                              model.FileID
	line                              uint32
	text                              model.TextRef
	builder                           *model.IRBuilder
	typedOperands, flowTypedOperands  bool
	expressionPolicy                  model.ExpressionPolicy
	policyKnown, debug, formAmbiguous bool
	syntaxPolicy                      model.SyntaxPolicy
	formCommand                       string
	callExpressions                   *model.ExprStore
	caseSensitive                     bool
	functionCaseSensitive             bool
	functionOrdinalIgnoreCase         bool
	functionCommonFold                bool
	namePolicy                        model.NamePolicy
	syntaxInvalid, syntaxUncertain    bool
}

type statementCompactor struct {
	statement model.Statement
	context   statementCompactContext
	record    model.StatementRecord
	detail    model.StatementDetail
}

func compactStatement(statement model.Statement, context statementCompactContext) model.StatementRecord {
	builder := context.builder
	c := statementCompactor{statement: statement, context: context}
	c.record = model.StatementRecord{
		Kind: statement.Kind, Location: model.SourceLocation{File: context.file, Line: context.line, Column: 1}, Text: context.text,
		Command: builder.Intern(statement.Command), Name: builder.Intern(statement.Name),
		Target: builder.Intern(statement.Target), First: builder.Intern(statement.First),
		FirstKind: statement.FirstKind, TokenCount: statement.TokenCount,
		OperandStart: operandStart(statement), OperandLen: uint32(len(statement.Operands)),
	}
	if c.context.syntaxInvalid || c.context.syntaxUncertain {
		return c.record
	}
	c.record.Flags |= model.StatementCallsParsed | model.StatementEvaluatedParsed | model.StatementIndexesParsed
	c.compactEvaluated()
	c.compactCalls()
	c.compactSyntax()
	c.compactAssignment()
	c.compactMutation()
	c.detail.FormTarget = compactFormTarget(statement, context.formCommand, context.formAmbiguous, context.text, builder, context.syntaxPolicy)
	c.detail.Indexes = compactIndexUses(statement, context)
	if c.detail != (model.StatementDetail{}) {
		c.record.Detail = builder.AddStatementDetail(c.detail)
	}
	return c.record
}

func (c *statementCompactor) compactEvaluated() {
	builder, text := c.context.builder, c.context.text
	if c.context.expressionPolicy.DebugOnly && !c.context.debug {
		return
	}
	spans := evaluatedOperandSpansWithSyntaxPolicy(c.statement, c.context.expressionPolicy, c.context.policyKnown, c.context.debug, c.context.syntaxPolicy)
	if subnames, arguments, ok := bracketCallSpans(c.statement, c.context.syntaxPolicy); ok && len(subnames) != 0 {
		operands := make([]model.OperandID, 0, len(subnames)+len(arguments))
		for _, span := range append(subnames, arguments...) {
			ref := builder.SliceText(text, uint32(span.start), uint32(span.end-span.start))
			operands = append(operands, builder.AddOperandWithPolicy(ref, c.context.syntaxPolicy))
		}
		c.detail.Construction = builder.AddOperandRange(operands)
	}
	formatted := []expressionSpan(nil)
	equal := assignmentEqual(c.statement.Text)
	stringAssignment := equal >= 0 && strings.HasSuffix(model.TrimSyntaxSpace(c.statement.Text[:equal], c.context.syntaxPolicy), "'") && !rawTextBuiltin(c.statement.Command)
	if stringAssignment {
		for _, span := range stringAssignmentFormattedSpans(c.statement.Text[equal+1:], c.context.syntaxPolicy) {
			formatted = append(formatted, expressionSpan{start: equal + 1 + span.start, end: equal + 1 + span.end})
		}
	} else if printValueExpressionCommand(strings.TrimPrefix(c.statement.Command, "DEBUG")) {
		base := int(operandStart(c.statement))
		spans := printValueFormattedSpans(c.statement.Operands, base, c.context.syntaxPolicy)
		if len(spans) != 0 {
			operands := make([]model.OperandID, len(spans))
			for i, span := range spans {
				ref := builder.SliceText(text, uint32(span.start), uint32(span.end-span.start))
				operands[i] = builder.AddOperandWithPolicy(ref, c.context.syntaxPolicy)
			}
			c.detail.Construction = builder.AddOperandRange(operands)
		}
	} else if allowFormattedFragments(c.statement.Command, c.context.expressionPolicy, c.context.policyKnown) {
		formatted = formattedStringExpressionSpansWithPolicy(c.statement.Text, c.context.syntaxPolicy)
	}
	if c.context.expressionPolicy.Mode == model.ExpressionEvaluationFormatted {
		formatted = formattedExpressionSpansWithPolicy(c.statement.Text, c.context.syntaxPolicy)
	}
	formattedSet := make(map[expressionSpan]struct{}, len(formatted))
	for _, span := range formatted {
		formattedSet[span] = struct{}{}
	}
	if equal >= 0 && !stringAssignment && c.context.expressionPolicy.Mode != model.ExpressionEvaluationFirst {
		for _, span := range formattedEvaluatedExpressionSpansWithPolicy(c.statement.Text[equal+1:], c.context.syntaxPolicy) {
			candidate := expressionSpan{start: equal + 1 + span.start, end: equal + 1 + span.end}
			if _, exists := formattedSet[candidate]; !exists {
				formatted = append(formatted, candidate)
				formattedSet[candidate] = struct{}{}
			}
		}
	}
	if len(formatted) != 0 {
		spans = appendUniqueExpressionSpans(spans, formatted)
	}
	if len(spans) != 0 {
		operands := make([]model.OperandID, len(spans))
		for i, span := range spans {
			ref := builder.SliceText(text, uint32(span.start), uint32(span.end-span.start))
			_, formattedSpan := formattedSet[expressionSpan(span)]
			if formattedSpan || c.statement.Command == "PRINTV" || c.statement.Command == "PRINTS" && strings.ContainsAny(c.statement.Operands, "/%") || rangeOutputCommand(c.statement.Command) && strings.Contains(c.statement.Operands, ":") &&
				(c.statement.Command != "PRINTS" || strings.Contains(c.statement.Operands, "?") || strings.Contains(c.statement.Operands, "&&") || strings.Contains(c.statement.Operands, "||")) {
				operands[i] = builder.AddOperandWithPolicy(ref, c.context.syntaxPolicy)
			} else {
				operands[i] = builder.AddUnparsedOperand(ref)
			}
		}
		c.detail.Evaluated = builder.AddOperandRange(operands)
	}
}

func rangeOutputCommand(command string) bool {
	switch command {
	case "PRINTS", "PRINTSL", "PRINTV":
		return true
	default:
		return false
	}
}

func (c *statementCompactor) compactCalls() {
	builder, text := c.context.builder, c.context.text
	if calls := statementCallsWithPolicy(c.statement, c.context.expressionPolicy, c.context.policyKnown, c.context.debug, c.context.syntaxPolicy); len(calls) != 0 {
		records := make([]model.ExpressionCallRecord, len(calls))
		for i, call := range calls {
			target := call.target
			if !c.context.functionCaseSensitive {
				if c.context.functionOrdinalIgnoreCase {
					target = model.OrdinalIgnoreCaseFold(target)
				} else if !c.context.functionCommonFold || !model.CommonFoldAmbiguous(target) {
					target = strings.ToUpper(target)
				}
			}
			var arguments []model.OperandID
			for _, argument := range call.arguments {
				arguments = append(arguments, builder.AddOperandWithPolicy(builder.SliceText(
					text, uint32(argument.start), uint32(argument.end-argument.start),
				), c.context.syntaxPolicy))
			}
			records[i] = model.ExpressionCallRecord{
				Target: builder.Intern(target), Arguments: builder.AddOperandRange(arguments),
				Text:     builder.SliceText(text, uint32(call.start), uint32(call.end-call.start)),
				Excluded: call.formattedDeferred,
			}
		}
		markExcludedCalls(c.statement, c.context, calls, records)
		c.detail.Calls = builder.AddExpressionCalls(records)
	}
}

func (c *statementCompactor) compactSyntax() {
	statement, builder, text := c.statement, c.context.builder, c.context.text
	if statement.Kind == model.StatementFunction {
		c.detail.Function = builder.AddFunctionHeader(model.ParseFunctionHeaderWithNamePolicy(statement.Text, c.context.namePolicy))
	}
	if declaration := model.ParseDeclarationWithPolicy(statement.Text, c.context.syntaxPolicy); declaration.Recognized {
		if declaration.Ambiguous {
			c.record.Flags |= model.StatementUncertainOperands
		}
		c.detail.Declaration = builder.AddDeclaration(declaration)
	}
	if frontendExpressionCommand(statement.Command) && model.TrimSyntaxSpace(statement.Operands, c.context.syntaxPolicy) != "" {
		start := operandStart(statement)
		c.detail.Expression = builder.AddOperandWithPolicy(builder.SliceText(text, uint32(start), uint32(len(statement.Operands))), c.context.syntaxPolicy)
	}
	if (c.context.typedOperands || c.context.flowTypedOperands) && model.TrimSyntaxSpace(statement.Operands, c.context.syntaxPolicy) != "" {
		c.detail.Operands = compactTypedOperands(statement, text, builder, c.context.syntaxPolicy)
	}
	if spans := staticCallArgumentSpans(statement); len(spans) != 0 {
		operands := make([]model.OperandID, len(spans))
		for i, span := range spans {
			operands[i] = builder.AddOperandWithPolicy(builder.SliceText(text, uint32(span.start), uint32(span.end-span.start)), c.context.syntaxPolicy)
		}
		c.detail.CallArguments = builder.AddOperandRange(operands)
	}
	if statement.Command == "CASE" {
		c.detail.Cases = compactCaseClauses(statement, text, builder, c.context.syntaxPolicy)
	}
}

func compactTypedOperands(statement model.Statement, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) model.OperandRange {
	base := operandStart(statement)
	cursor := model.NewTopLevelCursor(statement.Operands)
	var operands []model.OperandID
	for {
		_, start, end, ok := cursor.Next()
		if !ok {
			return builder.AddOperandRange(operands)
		}
		operands = append(operands, builder.AddOperandWithPolicy(
			builder.SliceText(text, base+uint32(start), uint32(end-start)),
			policy,
		))
	}
}

func (c *statementCompactor) compactAssignment() {
	statement, builder, text := c.statement, c.context.builder, c.context.text
	if equal := assignmentEqual(statement.Text); equal >= 0 && !rawTextBuiltin(statement.Command) {
		start := equal
		if start > 0 && strings.ContainsRune("+-*/%&|^", rune(statement.Text[start-1])) {
			start--
		}
		target := model.TrimSyntaxSpace(statement.Text[:start], c.context.syntaxPolicy)
		operator := model.TrimSyntaxSpace(statement.Text[start:equal+1], c.context.syntaxPolicy)
		targetEnd := start
		if before, ok := strings.CutSuffix(target, "'"); ok {
			target = model.TrimSyntaxSpace(before, c.context.syntaxPolicy)
			operator = "'" + operator
			if quote := strings.LastIndex(statement.Text[:start], "'"); quote >= 0 {
				targetEnd = quote
			}
		}
		targetID := builder.AddOperandWithPolicy(builder.SliceText(text, 0, uint32(targetEnd)), c.context.syntaxPolicy)
		valueID := builder.AddOperandWithPolicy(builder.SliceText(text, uint32(equal+1), uint32(len(statement.Text)-equal-1)), c.context.syntaxPolicy)
		c.detail.Assignment = builder.AddAssignment(model.AssignmentRecord{
			Target: targetID, Value: valueID, Operator: builder.Intern(operator),
		})
		setMutationTarget(&c.record, builder, target)
	}
	if start, end, ok := doubleEqualTargetSpan(statement.Text); ok {
		c.detail.DoubleEqual = builder.AddOperandWithPolicy(builder.SliceText(text, uint32(start), uint32(end-start)), c.context.syntaxPolicy)
	}
}

func (c *statementCompactor) compactMutation() {
	statement, builder, text := c.statement, c.context.builder, c.context.text
	trimmed := model.TrimSyntaxSpace(statement.Text, c.context.syntaxPolicy)
	var target string
	var ref model.TextRef
	var delta int8
	switch {
	case strings.HasSuffix(trimmed, "++"):
		target = model.TrimSyntaxSpace(strings.TrimSuffix(trimmed, "++"), c.context.syntaxPolicy)
		ref, delta = builder.SliceText(text, 0, uint32(len(statement.Text)-2)), 1
	case strings.HasSuffix(trimmed, "--"):
		target = model.TrimSyntaxSpace(strings.TrimSuffix(trimmed, "--"), c.context.syntaxPolicy)
		ref, delta = builder.SliceText(text, 0, uint32(len(statement.Text)-2)), -1
	case strings.HasPrefix(trimmed, "++"):
		target = model.TrimSyntaxSpace(strings.TrimPrefix(trimmed, "++"), c.context.syntaxPolicy)
		ref, delta = builder.OwnedText(target), 1
	case strings.HasPrefix(trimmed, "--"):
		target = model.TrimSyntaxSpace(strings.TrimPrefix(trimmed, "--"), c.context.syntaxPolicy)
		ref, delta = builder.OwnedText(target), -1
	default:
		return
	}
	operandID := builder.AddOperandWithPolicy(ref, c.context.syntaxPolicy)
	reader := builder.Reader()
	operand, _ := reader.Operand(operandID)
	node, ok := reader.Expr(operand.Expr)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return
	}
	setMutationTarget(&c.record, builder, target)
	c.detail.Increment, c.detail.IncrementBy = operandID, delta
}

func compactCaseClauses(statement model.Statement, text model.TextRef, builder *model.IRBuilder, policy model.SyntaxPolicy) model.CaseClauseRange {
	base := operandStart(statement)
	cursor := model.NewTopLevelCursor(statement.Operands)
	var clauses []model.CaseClauseRecord
	for {
		raw, start, end, ok := cursor.Next()
		if !ok {
			break
		}
		clause := model.CaseClauseRecord{Text: builder.SliceText(text, base+uint32(start), uint32(end-start))}
		compactCaseClause(&clause, raw, builder, policy)
		clauses = append(clauses, clause)
	}
	return builder.AddCaseClauseRange(clauses)
}

func compactCaseClause(clause *model.CaseClauseRecord, raw string, builder *model.IRBuilder, policy model.SyntaxPolicy) {
	value := model.TrimSyntaxSpace(raw, policy)
	valueStart := trimmedCaseStart(raw, policy)
	if tail, ok := caseComparisonPrefix(value, policy); ok {
		clause.Comparison = true
		operator, rest := caseComparison(tail, policy)
		clause.Operator = builder.Intern(operator)
		restStart := max(strings.Index(tail, rest), 0)
		tailStart := strings.Index(value, tail)
		if tailStart < 0 {
			tailStart = 2
		}
		clause.Values = builder.AddOperandRange([]model.OperandID{caseOperandAt(builder, clause.Text, valueStart+tailStart+restStart, rest, policy)})
		return
	}
	if left, right, leftStart, rightStart, ok := caseRangeSpans(value, policy); ok {
		clause.Values = builder.AddOperandRange([]model.OperandID{
			caseOperandAt(builder, clause.Text, valueStart+leftStart, left, policy), caseOperandAt(builder, clause.Text, valueStart+rightStart, right, policy),
		})
		return
	}
	clause.Values = builder.AddOperandRange([]model.OperandID{caseOperandAt(builder, clause.Text, valueStart, value, policy)})
}

func caseComparison(value string, policy model.SyntaxPolicy) (string, string) {
	for _, operator := range []string{"==", "!=", "<>", "<=", ">=", "<<", ">>", "&&", "||", "^^", "!&", "!|", "+", "-", "*", "/", "%", "&", "|", "^", "<", ">", "="} {
		if strings.HasPrefix(value, operator) {
			return operator, model.TrimSyntaxSpace(value[len(operator):], policy)
		}
	}
	return "", model.TrimSyntaxSpace(value, policy)
}

func caseOperandAt(builder *model.IRBuilder, text model.TextRef, start int, value string, policy model.SyntaxPolicy) model.OperandID {
	if start < 0 {
		return 0
	}
	return builder.AddOperandWithPolicy(builder.SliceText(text, uint32(start), uint32(len(value))), policy)
}

func caseRangeSpans(source string, policy model.SyntaxPolicy) (left, right string, leftStart, rightStart int, ok bool) {
	toStart, toEnd, count, depth := -1, -1, 0, 0
	cursor := model.NewSyntaxCursorWithPolicy(source, policy)
	for {
		token, found := cursor.Next()
		if !found {
			break
		}
		if token.Kind == model.TokenPunct {
			switch token.Text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
			continue
		}
		if depth == 0 && token.Kind == model.TokenWord && strings.EqualFold(token.Text, "TO") &&
			caseRangeSeparatorBoundary(source, token, policy) {
			toStart, toEnd, count = token.Byte, token.Byte+token.Width, count+1
		}
	}
	if count != 1 {
		return "", "", 0, 0, false
	}
	leftStart, leftEnd := trimCaseSpan(source[:toStart], policy)
	rightStart, rightEnd := trimCaseSpan(source[toEnd:], policy)
	rightStart += toEnd
	rightEnd += toEnd
	if leftStart >= leftEnd || rightStart >= rightEnd {
		return "", "", 0, 0, false
	}
	return source[leftStart:leftEnd], source[rightStart:rightEnd], leftStart, rightStart, true
}

func trimCaseSpan(source string, policy model.SyntaxPolicy) (int, int) {
	start, end := 0, len(source)
	for start < end {
		r, size := utf8.DecodeRuneInString(source[start:])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		start += size
	}
	for end > start {
		r, size := utf8.DecodeLastRuneInString(source[:end])
		if !model.IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		end -= size
	}
	return start, end
}

func trimmedCaseStart(source string, policy model.SyntaxPolicy) int {
	start, _ := trimCaseSpan(source, policy)
	return start
}

func caseRangeSeparatorBoundary(source string, token model.SyntaxToken, policy model.SyntaxPolicy) bool {
	if token.Byte == 0 || token.Byte+token.Width >= len(source) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(source[:token.Byte])
	after, _ := utf8.DecodeRuneInString(source[token.Byte+token.Width:])
	return model.IsSyntaxSpaceWithPolicy(before, policy) && model.IsSyntaxSpaceWithPolicy(after, policy)
}

func frontendExpressionCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "WHILE", "REPEAT", "LOOP", "SIF", "SELECTCASE", "RETURNF", "SKIPDISP":
		return true
	default:
		return false
	}
}

func caseComparisonPrefix(source string, policy model.SyntaxPolicy) (string, bool) {
	first, firstSize := utf8.DecodeRuneInString(source)
	second, secondSize := utf8.DecodeRuneInString(source[firstSize:])
	if firstSize == 0 || secondSize == 0 || unicode.ToUpper(first) != 'I' || unicode.ToUpper(second) != 'S' {
		return "", false
	}
	prefixSize := firstSize + secondSize
	r, size := utf8.DecodeRuneInString(source[prefixSize:])
	if size == 0 {
		return "", false
	}
	if !model.IsSyntaxSpaceWithPolicy(r, policy) && !strings.ContainsRune("+-*/%&|^<>=!", r) {
		return "", false
	}
	return model.TrimSyntaxSpace(source[prefixSize:], policy), true
}

func mutationSymbol(builder *model.IRBuilder, source string) model.SymbolID {
	name, _, ok := operandTarget(source)
	if !ok {
		return 0
	}
	return builder.Intern(name)
}

func setMutationTarget(record *model.StatementRecord, builder *model.IRBuilder, source string) {
	if target := mutationSymbol(builder, source); target != 0 {
		record.Target = target
		record.Flags |= model.StatementMutationTargetFlag
	}
}

func operandTarget(source string) (string, bool, bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if source == "" {
		return "", false, false
	}
	end := 0
	for end < len(source) {
		r, size := utf8.DecodeRuneInString(source[end:])
		if !macroIdentifierRune(r) {
			break
		}
		end += size
	}
	if end == 0 || end < len(source) && source[end] != ':' {
		return "", false, false
	}
	return source[:end], end < len(source), true
}

func operandStart(statement model.Statement) uint32 {
	return statement.OperandStart
}
