package analysis

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *projectAnalyzer) checkIncrementExpressions(project model.Project) {
	if !a.names.VariableKnown() || !a.sourceContentsComplete || project.SourceSetAmbiguous() {
		return
	}
	var seen incrementCandidateIndex
	validDeclarations := make(map[model.StatementID]bool, len(a.result.Declarations))
	for _, declaration := range a.result.Declarations {
		validDeclarations[declaration.Statement] = declaration.Valid
	}
	previousFunction, previousLocals := a.function, a.locals
	a.locals = nil
	defer func() { a.function, a.locals = previousFunction, previousLocals }()
	for _, source := range project.SourceView() {
		if source.SourceSetAmbiguous {
			continue
		}
		a.function = ""
		a.locals = nil
		ownerKnown := true
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			at := model.Location{File: source.Path, Line: int(line.Line), Column: 1}
			if statement.Kind == model.StatementFunction {
				var known bool
				a.function, known = a.names.FunctionDefinition(statement.Name)
				ownerKnown = known && !line.Ambiguous && line.ConditionalDepth == 0 && !a.symbols.IsAmbiguous(a.function)
				if known && line.FunctionScopeCertain && readFunctionHeader(source.IR, line.Statement).Error != "" {
					ownerKnown = true
				}
				a.locals = a.symbols.ScopeIndices(a.function, source.Path)
			}
			if !ownerKnown || line.Ambiguous || line.ConditionalDepth != 0 || a.uncertainLocations[at] {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok || record.Flags&model.StatementSyntaxInvalid != 0 {
				continue
			}
			detail, _ := source.IR.StatementDetail(record.Detail)
			if statement.Kind == model.StatementFunction {
				continue
			}
			if statement.Kind == model.StatementDirective {
				declaration, ok := readDeclaration(source.IR, record)
				if !ok || !validDeclarations[line.Statement] {
					continue
				}
				declaration.EachDimension(func(value string) bool { a.checkIncrementExpression(value, at, "ERA170", &seen); return true })
				declaration.EachInitializer(func(value string) bool { a.checkIncrementExpression(value, at, "ERA170", &seen); return true })
				continue
			}
			if statement.Kind != model.StatementCommand {
				continue
			}
			if !a.config.Debug {
				if spec, ok := contracts.BuiltinView(statement.Command); ok && spec.CommandArguments == contracts.BuiltinArgumentsDebugOnly {
					continue
				}
			}
			assignment, assigned := source.IR.Assignment(detail.Assignment)
			rawString := false
			var rawValue string
			if assigned {
				target, targetOK := source.IR.Operand(assignment.Target)
				if !targetOK {
					continue
				}
				targetText := source.IR.Text(target.Text)
				a.checkIncrementExpression(targetText, at, "ERA159", &seen)
				argument := a.argument(targetText)
				declaration, known := a.argumentDeclaration(argument)
				if !known {
					continue
				}
				operator := source.IR.Symbol(assignment.Operator)
				if strings.HasPrefix(operator, "'") && !declaration.String || declaration.String && operator != "=" && !strings.HasPrefix(operator, "'") {
					continue
				}
				rawString = declaration.String && operator == "="
				if value, ok := source.IR.Operand(assignment.Value); ok {
					rawValue = strings.TrimSpace(source.IR.Text(value.Text))
					if rawString {
						model.WalkFormattedBodyExpressions(rawValue, model.DefaultSyntaxPolicy(), func(expression string) {
							a.checkPlainIncrementExpression(expression, at, "ERA159", &seen)
						})
					} else {
						a.checkIncrementExpression(rawValue, at, "ERA159", &seen)
					}
				}
			}
			if !assigned && contracts.FormattedArguments(statement.Command) {
				model.WalkFormattedBodyExpressions(statement.Operands, model.DefaultSyntaxPolicy(), func(expression string) {
					a.checkPlainIncrementExpression(expression, at, "ERA159", &seen)
				})
			}
			checkType := func(expression string, role model.FormattedExpressionRole) {
				stringValue, known := a.argumentValueType(expression, false)
				if !known || stringValue == (role == model.FormattedStringValue) {
					return
				}
				candidate := model.DiagnosticCandidate{At: at, Code: "ERA159", Message: "formatted expression has the wrong value type"}
				if !seen.has(a.result.Candidates, candidate) {
					a.result.Candidates = append(a.result.Candidates, candidate)
				}
			}
			formattedOffset := 0
			checkFormatted := func(expression string, role model.FormattedExpressionRole) {
				checkType(expression, role)
				text := source.IR.Text(record.Text)
				index := strings.Index(text[formattedOffset:], expression)
				if index < 0 {
					return
				}
				formattedOffset += index
				span := record.Text.Slice(uint32(formattedOffset), uint32(len(expression)))
				a.checkOperatorExpression(expression, at, line.Statement, span, &seen)
				formattedOffset += len(expression)
			}
			if rawString {
				model.WalkFormattedBodyDirectExpressions(rawValue, model.DefaultSyntaxPolicy(), checkFormatted)
			} else if !assigned && contracts.FormattedArguments(statement.Command) {
				model.WalkFormattedBodyDirectExpressions(statement.Operands, model.DefaultSyntaxPolicy(), checkFormatted)
			}
			model.WalkFormattedStringTypedExpressions(statement.Text, model.DefaultSyntaxPolicy(), checkType)
			for _, operand := range source.IR.Operands(detail.Evaluated) {
				text := source.IR.Text(operand.Text)
				if rawString && strings.TrimSpace(text) == rawValue {
					continue
				}
				if assigned && !rawString && model.PlainStringContainsOperand(statement.Text, record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
					continue
				}
				a.checkIncrementExpression(text, at, "ERA159", &seen)
				command := strings.TrimPrefix(statement.Command, "DEBUG")
				if assigned && !rawString || operatorExpressionCommand(command) {
					a.checkOperatorExpression(text, at, line.Statement, operand.Text, &seen)
				}
			}
		}
	}
}

func operatorExpressionCommand(command string) bool {
	operation := contracts.ExecutionFor(command).Operation
	if operation == contracts.OpPrintValue || operation == contracts.OpPrintString {
		return true
	}
	switch command {
	case "IF", "SIF", "ELSEIF", "WHILE", "RETURN", "RETURNF":
		return true
	}
	return false
}

func (a *projectAnalyzer) checkOperatorExpression(source string, at model.Location, statement model.StatementID, span model.TextRef, seen *incrementCandidateIndex) {
	if !strings.ContainsAny(source, "+-*/%&|^~!=<>?:") {
		return
	}
	policy, known := semanticCallSyntaxPolicy(a.loader.Runtime)
	if !known {
		return
	}
	store := model.NewExprStore()
	root, positions, ok := model.ParseExecutionExpressionPositions(&store, source, policy)
	if !ok {
		return
	}
	occurrence := func(id model.ExprID) model.TextRef {
		end, found := positions[id]
		if !found || end <= 0 || end > len(source) {
			return span
		}
		return span.Slice(0, uint32(end))
	}

	var inspect func(model.ExprID) (bool, bool, string, model.ExprID)
	inspect = func(id model.ExprID) (bool, bool, string, model.ExprID) {
		node, ok := store.Node(id)
		if !ok {
			return false, false, "", 0
		}
		var children []model.ExprID
		switch node.Kind {
		case model.ExprUnary:
			children = []model.ExprID{node.Left}
		case model.ExprBinary:
			children = []model.ExprID{node.Left, node.Right}
		case model.ExprConditional:
			children = []model.ExprID{node.Left, node.Right, node.Third}
		case model.ExprCall, model.ExprArray:
			children = store.Args(node)
			if node.Kind == model.ExprArray && node.Count > 1 {
				name := a.names.VariableReference(store.Symbol(node.Symbol()))
				if variable, known := a.variable(name); known && variable.TypeKnown && !variable.UnknownArray {
					rank := len(variable.Dimensions)
					if variable.Character {
						rank++
					}
					if int(node.Count) > rank {
						if a.invalidIndexShapes == nil {
							a.invalidIndexShapes = make(map[model.Location]bool)
						}
						a.invalidIndexShapes[at] = true
						candidate := model.DiagnosticCandidate{At: at, Code: "ERA138", Message: fmt.Sprintf("%s has no dimension %d", name, rank+1)}
						if !seen.has(a.result.Candidates, candidate) {
							a.result.Candidates = append(a.result.Candidates, candidate)
							a.recordExpressionParseCandidate(statement, occurrence(id), candidate)
						}
					}
				}
			}
		}
		var kinds [3]bool
		var known [3]bool
		for i, child := range children {
			value, valid, op, at := inspect(child)
			if op != "" {
				return false, false, op, at
			}
			if i < len(kinds) {
				kinds[i], known[i] = value, valid
			}
		}
		switch node.Kind {
		case model.ExprUnary:
			if known[0] && kinds[0] {
				return false, false, store.Symbol(node.Symbol()), id
			}
			return false, known[0], "", 0
		case model.ExprBinary:
			if !known[0] || !known[1] {
				return false, false, "", 0
			}
			op := store.Symbol(node.Symbol())
			if kinds[0] != kinds[1] {
				if op == "*" {
					return true, true, "", 0
				}
				return false, false, op, id
			}
			if kinds[0] {
				switch op {
				case "+":
					return true, true, "", 0
				case "==", "!=", "<>", "<", "<=", ">", ">=":
					return false, true, "", 0
				default:
					return false, false, op, id
				}
			}
			return false, true, "", 0
		case model.ExprConditional:
			if known[0] && kinds[0] || known[1] && known[2] && kinds[1] != kinds[2] {
				return false, false, "?", id
			}
			return kinds[1], known[0] && known[1] && known[2], "", 0
		default:
			value, valid := a.expressionValueType(&store, id)
			return value, valid, "", 0
		}
	}
	if _, _, op, atNode := inspect(root); op != "" {
		candidate := model.DiagnosticCandidate{At: at, Code: "ERA159", Message: fmt.Sprintf("invalid operator %q for operand types", op)}
		if !seen.has(a.result.Candidates, candidate) {
			a.result.Candidates = append(a.result.Candidates, candidate)
			a.recordExpressionParseCandidate(statement, occurrence(atNode), candidate)
		}
	}
}

func (a *projectAnalyzer) checkIncrementExpression(source string, at model.Location, syntaxCode string, seen *incrementCandidateIndex) {
	if !strings.ContainsAny(source, "+-!~") {
		return
	}
	model.WalkFormattedStringExpressions(source, model.DefaultSyntaxPolicy(), func(expression string) {
		a.checkPlainIncrementExpression(expression, at, syntaxCode, seen)
	})
	a.checkPlainIncrementExpression(source, at, syntaxCode, seen)
}

func (a *projectAnalyzer) checkPlainIncrementExpression(source string, at model.Location, syntaxCode string, seen *incrementCandidateIndex) {
	if !strings.ContainsAny(source, "+-!~") {
		return
	}
	var syntaxIssue string
	switch {
	case model.HasAdjacentUnaryOperators(source, model.DefaultSyntaxPolicy()):
		syntaxIssue = "consecutive unary operators are not allowed"
	case model.HasInvalidNegatedPostfix(source, model.DefaultSyntaxPolicy()):
		syntaxIssue = "postfix increment or decrement after logical negation requires grouping the mutation"
	}
	if syntaxIssue != "" {
		candidate := model.DiagnosticCandidate{At: at, Code: syntaxCode, Message: syntaxIssue}
		if !seen.has(a.result.Candidates, candidate) {
			a.result.Candidates = append(a.result.Candidates, candidate)
		}
		return
	}
	if !strings.Contains(source, "++") && !strings.Contains(source, "--") {
		return
	}
	store := model.NewExprStore()
	id, ok := model.ParseExecutionExpressionWithPolicy(&store, source, model.DefaultSyntaxPolicy())
	if !ok {
		return
	}
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		node, ok := store.Node(id)
		if !ok {
			return
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if target, ok := store.Node(node.Left); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
					name := a.names.VariableReference(store.Symbol(target.Symbol()))
					if variable, known := a.variable(name); known && variable.TypeKnown && variable.Count <= 1 && variable.Constant {
						code := syntaxCode
						if code == "ERA159" {
							code = "ERA156"
						}
						candidate := model.DiagnosticCandidate{At: at, Code: code, Message: fmt.Sprintf("increment or decrement of CONST %q", name)}
						if !seen.has(a.result.Candidates, candidate) {
							a.result.Candidates = append(a.result.Candidates, candidate)
						}
					}
				}
			}
		}
		switch node.Kind {
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		case model.ExprCall, model.ExprArray:
			for _, argument := range store.Args(node) {
				visit(argument)
			}
		}
	}
	visit(id)
}

type incrementCandidateIndex struct {
	seen    map[model.DiagnosticCandidate]struct{}
	indexed int
}

func (index *incrementCandidateIndex) has(candidates []model.DiagnosticCandidate, want model.DiagnosticCandidate) bool {
	if index.seen == nil {
		index.seen = make(map[model.DiagnosticCandidate]struct{}, len(candidates))
	}
	for _, candidate := range candidates[index.indexed:] {
		index.seen[candidate] = struct{}{}
	}
	index.indexed = len(candidates)
	_, found := index.seen[want]
	return found
}
