package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func sourceSHA256(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}

var sourceRenameTokenPattern = regexp.MustCompile(`\[\[.*?\]\]`)

func sourceHasRenameTokens(source string) bool {
	return sourceRenameTokenPattern.FindStringIndex(source) != nil
}

func applyRenameSource(request Request, source string) string {
	if request.renameAmbiguous {
		if !strings.Contains(source, "[[") {
			return source
		}
		if len(request.renameAlternatives) < 2 {
			if request.renamePartialSafe {
				return request.Rename.Apply(source)
			}
			return source
		}
		var out strings.Builder
		out.Grow(len(source))
		cursor := model.NewLineCursor(source)
		last := 0
		for {
			line, _, offset, length, ok := cursor.NextSpan()
			if !ok {
				break
			}
			start, end := int(offset), int(offset+length)
			out.WriteString(source[last:start])
			chosen := line
			if strings.Contains(line, "[[") {
				first := applyRenameLine(request.renameAlternatives[0], line)
				chosen = first
				agree := true
				plain := plainRenamePrint(first, requestSyntaxPolicy(request))
				firstStatement := model.ParseStatementWithPolicy(first, requestSyntaxPolicy(request))
				sameStatement := firstStatement.Kind == model.StatementCommand && firstStatement.Text != ""
				representative := first
				if sourceHasRenameTokens(first) {
					representative = ""
				}
				for _, alternative := range request.renameAlternatives[1:] {
					current := applyRenameLine(alternative, line)
					currentStatement := model.ParseStatementWithPolicy(current, requestSyntaxPolicy(request))
					plain = plain && plainRenamePrint(current, requestSyntaxPolicy(request)) && currentStatement.Command == firstStatement.Command
					sameStatement = sameStatement && currentStatement.Kind == firstStatement.Kind && currentStatement.Text == firstStatement.Text
					if representative == "" && !sourceHasRenameTokens(current) {
						representative = current
					}
					if current != first {
						chosen = line
						agree = false
					}
				}
				if !agree {
					if (plain || sameStatement) && representative != "" {
						chosen = representative
					} else if request.renamePartialSafe {
						chosen = request.Rename.Apply(line)
					}
				}
			}
			out.WriteString(chosen)
			last = end
		}
		out.WriteString(source[last:])
		return out.String()
	}
	return request.Rename.Apply(source)
}

func applyRenameLine(table model.RenameTable, line string) string {
	if table.Legacy && table.Independent(line) {
		table.Legacy = false
	}
	return table.Apply(line)
}

func plainRenamePrint(line string, policy model.SyntaxPolicy) bool {
	statement := model.ParseStatementWithPolicy(line, policy)
	switch statement.Command {
	case "PRINTS", "PRINTSL", "PRINTSW", "PRINTSK", "PRINTSD", "PRINTSINGLES", "PRINTV":
	case "PRINTL":
		return statement.Operands != "" && !strings.ContainsAny(statement.Operands, "\\%{}\r\n")
	default:
		return false
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, statement.Command+" ") && !strings.HasPrefix(line, statement.Command+"\t") {
		return false
	}
	literal := strings.TrimSpace(line[len(statement.Command):])
	if len(literal) < 2 || literal[0] != '"' || literal[len(literal)-1] != '"' {
		return false
	}
	for _, r := range literal[1 : len(literal)-1] {
		if r == '"' || r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func applyAgreedRenameHeaders(request Request, source, text string, macros, unknown map[string]string) string {
	if !request.renameAmbiguous || len(request.renameAlternatives) < 2 || !strings.Contains(source, "[[") ||
		syntaxPolicyUncertain(request) || syntaxCasePolicyUncertain(request) {
		return text
	}
	policy := requestSyntaxPolicy(request)
	original, current := model.NewLineCursor(source), model.NewLineCursor(text)
	var out strings.Builder
	out.Grow(len(text))
	last := 0
	for {
		line, _, _, _, ok := original.NextSpan()
		if !ok {
			break
		}
		transformed, _, offset, length, present := current.NextSpan()
		if !present {
			return text
		}
		start, end := int(offset), int(offset+length)
		out.WriteString(text[last:start])
		chosen := transformed
		trimmed := strings.TrimSpace(line)
		if transformed == line && sourceHasRenameTokens(line) && (strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "[[")) {
			var agreed string
			for i, alternative := range request.renameAlternatives {
				candidate := applyRenameLine(alternative, line)
				statement := model.ParseStatementWithPolicy(candidate, policy)
				if statement.Kind != model.StatementFunction || sourceHasRenameTokens(candidate) {
					agreed = ""
					break
				}
				context := MacroExpansionContext{Statement: statement, ExpandDeclarationNames: true,
					SyntaxPolicy: policy, SyntaxPolicyKnown: !syntaxPolicyUncertain(request) && !syntaxCasePolicyUncertain(request),
					OrdinalIgnoreCase: requestUsesOrdinalIgnoreCase(request), CommonFold: requestUsesCommonFold(request)}
				if _, _, changed := ExpandStatementMacros(candidate, unknown, context); changed {
					agreed = ""
					break
				}
				expanded, cyclic, _ := ExpandStatementMacros(candidate, macros, context)
				if cyclic || i != 0 && !equivalentRenameHeader(agreed, expanded, request) {
					agreed = ""
					break
				}
				agreed = expanded
			}
			if agreed != "" {
				chosen = agreed
			}
		}
		out.WriteString(chosen)
		last = end
	}
	out.WriteString(text[last:])
	return out.String()
}

func equivalentRenameHeader(a, b string, request Request) bool {
	if a == b {
		return true
	}
	policy := requestSyntaxPolicy(request)
	left, right := model.ParseStatementWithPolicy(a, policy), model.ParseStatementWithPolicy(b, policy)
	if left.Kind != model.StatementFunction || right.Kind != model.StatementFunction {
		return false
	}
	namePolicy := model.NamePolicyForRuntime(request.Runtime)
	leftName, leftOK := namePolicy.NormalizeDefinition(model.NameFunctions, left.Name)
	rightName, rightOK := namePolicy.NormalizeDefinition(model.NameFunctions, right.Name)
	if !leftOK || !rightOK || leftName != rightName {
		return false
	}
	leftAt, rightAt := strings.Index(left.Text, left.Name), strings.Index(right.Text, right.Name)
	if leftAt < 0 || rightAt < 0 {
		return false
	}
	leftTail := strings.TrimSpace(left.Text[leftAt+len(left.Name):])
	rightTail := strings.TrimSpace(right.Text[rightAt+len(right.Name):])
	if leftTail == rightTail {
		return true
	}
	if emptyRenameSignature(leftTail) && emptyRenameSignature(rightTail) {
		return true
	}
	if !strings.HasPrefix(leftTail, "(") || !strings.HasSuffix(leftTail, ")") ||
		!strings.HasPrefix(rightTail, "(") || !strings.HasSuffix(rightTail, ")") {
		return false
	}
	leftHeader := model.ParseFunctionHeaderWithNamePolicy(left.Text, namePolicy)
	rightHeader := model.ParseFunctionHeaderWithNamePolicy(right.Text, namePolicy)
	leftArgs, leftArgsOK := model.FunctionHeaderArguments(left.Text)
	rightArgs, rightArgsOK := model.FunctionHeaderArguments(right.Text)
	if leftHeader.Error != "" || rightHeader.Error != "" || !leftHeader.HasSignature || !rightHeader.HasSignature ||
		!leftArgsOK || !rightArgsOK || len(leftArgs) != len(leftHeader.Parameters) || len(rightArgs) != len(rightHeader.Parameters) ||
		len(leftArgs) != len(rightArgs) {
		return false
	}
	for i := range leftArgs {
		a, b := &leftHeader.Parameters[i], &rightHeader.Parameters[i]
		leftTerm, leftDefault, leftHasDefault := renameHeaderArgument(leftArgs[i])
		rightTerm, rightDefault, rightHasDefault := renameHeaderArgument(rightArgs[i])
		if leftHasDefault != rightHasDefault ||
			!equivalentRenameTerm(leftTerm, rightTerm, a.Term == b.Term, policy, namePolicy) ||
			!equivalentRenameDefault(leftDefault, rightDefault, leftHasDefault, policy) {
			return false
		}
		a.Term, b.Term, a.Default, b.Default = "", "", "", ""
	}
	return reflect.DeepEqual(leftHeader, rightHeader)
}

func renameHeaderArgument(source string) (string, string, bool) {
	if equal := assignmentEqual(source); equal >= 0 {
		return source[:equal], source[equal+1:], true
	}
	return source, "", false
}

func equivalentRenameTerm(a, b string, sameNormalized bool, syntax model.SyntaxPolicy, names model.NamePolicy) bool {
	left, right := model.NewExprStore(), model.NewExprStore()
	leftID, leftOK := model.ParseExpressionWithPolicy(&left, a, syntax)
	rightID, rightOK := model.ParseExpressionWithPolicy(&right, b, syntax)
	x, xOK := left.Node(leftID)
	y, yOK := right.Node(rightID)
	if !leftOK || !rightOK || !xOK || !yOK || x.Kind != y.Kind || x.Kind != model.ExprName && x.Kind != model.ExprArray {
		return false
	}
	if sameNormalized {
		return true
	}
	if x.Kind != model.ExprArray || x.Count != y.Count {
		return false
	}
	xName, xNameOK := names.Normalize(model.NameVariables, left.Symbol(x.Symbol()))
	yName, yNameOK := names.Normalize(model.NameVariables, right.Symbol(y.Symbol()))
	if !xNameOK || !yNameOK || xName != yName {
		return false
	}
	xArgs, yArgs := left.Args(x), right.Args(y)
	for i := range xArgs {
		if !equivalentRenameConstant(&left, xArgs[i], &right, yArgs[i], false) {
			return false
		}
	}
	return true
}

func equivalentRenameDefault(a, b string, present bool, policy model.SyntaxPolicy) bool {
	if !present {
		return true
	}
	left, right := model.NewExprStore(), model.NewExprStore()
	leftID, leftOK := model.ParseExpressionWithPolicy(&left, a, policy)
	rightID, rightOK := model.ParseExpressionWithPolicy(&right, b, policy)
	_, xOK := left.Node(leftID)
	_, yOK := right.Node(rightID)
	if !leftOK || !rightOK || !xOK || !yOK {
		return false
	}
	return a == b || equivalentRenameConstant(&left, leftID, &right, rightID, true)
}

func equivalentRenameConstant(left *model.ExprStore, leftID model.ExprID, right *model.ExprStore, rightID model.ExprID, allowString bool) bool {
	x, xOK := left.Node(leftID)
	y, yOK := right.Node(rightID)
	if !xOK || !yOK || x.Kind != y.Kind {
		return false
	}
	switch x.Kind {
	case model.ExprInteger:
		return x.Data == y.Data
	case model.ExprString:
		return allowString && !x.Formatted() && !y.Formatted() && left.Symbol(x.Symbol()) == right.Symbol(y.Symbol())
	case model.ExprUnary:
		op := left.Symbol(x.Symbol())
		return op != "++" && op != "--" && op != "++post" && op != "--post" &&
			op == right.Symbol(y.Symbol()) && equivalentRenameConstant(left, x.Left, right, y.Left, false)
	case model.ExprBinary:
		return left.Symbol(x.Symbol()) == right.Symbol(y.Symbol()) &&
			equivalentRenameConstant(left, x.Left, right, y.Left, false) &&
			equivalentRenameConstant(left, x.Right, right, y.Right, false)
	case model.ExprConditional:
		return equivalentRenameConstant(left, x.Left, right, y.Left, false) &&
			equivalentRenameConstant(left, x.Right, right, y.Right, allowString) &&
			equivalentRenameConstant(left, x.Third, right, y.Third, allowString)
	default:
		return false
	}
}

func emptyRenameSignature(tail string) bool {
	return tail == "" || len(tail) >= 2 && tail[0] == '(' && tail[len(tail)-1] == ')' && strings.TrimSpace(tail[1:len(tail)-1]) == ""
}

type renameScalarAssignment struct {
	name, op string
	value    int64
}

func parseRenameScalarAssignment(line string, policy model.SyntaxPolicy) (renameScalarAssignment, bool) {
	statement := model.ParseStatementWithPolicy(line, policy)
	if statement.Kind != model.StatementCommand {
		return renameScalarAssignment{}, false
	}
	parts, ok := model.ParseAssignmentParts(statement.Text, policy)
	if !ok {
		return renameScalarAssignment{}, false
	}
	target := model.TrimSyntaxSpace(statement.Text[:parts.Start], policy)
	value := model.TrimSyntaxSpace(statement.Text[parts.Equal+1:], policy)
	store := model.NewExprStore()
	targetID, targetOK := model.ParseExpressionWithPolicy(&store, target, policy)
	targetNode, targetFound := store.Node(targetID)
	valueID, valueOK := model.ParseExpressionWithPolicy(&store, value, policy)
	valueNode, valueFound := store.Node(valueID)
	if !targetOK || !targetFound || targetNode.Kind != model.ExprName || targetNode.Grouped() ||
		!valueOK || !valueFound || valueNode.Kind != model.ExprInteger || valueNode.Grouped() {
		return renameScalarAssignment{}, false
	}
	return renameScalarAssignment{name: target, op: parts.Operator, value: int64(valueNode.Data)}, true
}

func applyRenamePredecessor(request Request, source, text string) string {
	if !request.renameAmbiguous || len(request.renameAlternatives) < 2 ||
		syntaxPolicyUncertain(request) || syntaxCasePolicyUncertain(request) ||
		strings.Count(source, "[[") != 1 || len(sourceRenameTokenPattern.FindAllString(source, -1)) != 1 {
		return text
	}
	withoutToken := sourceRenameTokenPattern.ReplaceAllString(source, "")
	if strings.ContainsAny(withoutToken, "[]{}") || strings.Contains(source, ";!;") ||
		strings.Contains(source, ";#;") || strings.Contains(source, ";^;") {
		return text
	}
	policy := requestSyntaxPolicy(request)
	lines, issues := LogicalLinesWithReplacementPolicy("", source, continuationReplacement(request), policy)
	if len(issues) != 0 {
		return text
	}
	var declarations map[string]int
	var previous model.LogicalLine
	var chosenLine uint32
	var chosen string
	for _, line := range lines {
		statement := model.ParseStatementWithPolicy(line.Text, policy)
		if statement.Command == "SIF" || statement.Command == "#DEFINE" || runtimelex.PrintDataCommand(statement.Command) ||
			statement.Command == "STRDATA" || statement.Command == "DATA" || statement.Command == "DATAFORM" ||
			statement.Command == "DATALIST" || statement.Command == "ENDLIST" || statement.Command == "ENDDATA" {
			return text
		}
		if statement.Kind == model.StatementFunction {
			declarations = map[string]int{}
		}
		if declarations != nil && statement.Command == "#DIM" {
			declarations[model.TrimSyntaxSpace(statement.Operands, policy)]++
		}
		if sourceHasRenameTokens(line.Text) {
			if declarations == nil || previous.EndLine+1 != line.Line {
				return text
			}
			before, ok := parseRenameScalarAssignment(previous.Text, policy)
			if !ok || before.op != "=" || before.value != 0 || declarations[before.name] != 1 {
				return text
			}
			var value int64
			for i, alternative := range request.renameAlternatives {
				candidate := applyRenameLine(alternative, line.Text)
				after, ok := parseRenameScalarAssignment(candidate, policy)
				if !ok || strings.ContainsAny(candidate, "\r\n") || sourceHasRenameTokens(candidate) || after.name != before.name ||
					(after.op != "=" && after.op != "+=") || i > 0 && after.value != value {
					return text
				}
				value = after.value
				if after.op == "=" {
					chosen = candidate
				}
			}
			if chosen == "" {
				return text
			}
			chosenLine = line.Line
		}
		previous = line
	}
	if chosenLine == 0 {
		return text
	}
	cursor := model.NewLineCursor(text)
	var out strings.Builder
	last := 0
	for {
		_, line, offset, length, ok := cursor.NextSpan()
		if !ok {
			break
		}
		if uint32(line) != chosenLine {
			continue
		}
		start, end := int(offset), int(offset+length)
		out.WriteString(text[last:start])
		out.WriteString(chosen)
		last = end
		break
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

func renameTargetUncertain(request Request, statement model.Statement) bool {
	if !request.renameAmbiguous || !model.IsStaticCall(statement.Command) || statement.Target == "" {
		return false
	}
	return request.renameUnknownTargets || request.renameAmbiguousTargets[renameFold(statement.Target)]
}

func renameFold(value string) string {
	return strings.Map(func(r rune) rune {
		minimum := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minimum {
				minimum = next
			}
		}
		return minimum
	}, value)
}

func preprocessProject(project model.Project, request Request, candidates []model.DiagnosticCandidate) (model.Project, []model.DiagnosticCandidate) {
	project, candidates, _ = preprocessProjectWithSuppressions(project, request, candidates)
	return project, candidates
}

func preprocessProjectWithSuppressions(project model.Project, request Request, candidates []model.DiagnosticCandidate) (model.Project, []model.DiagnosticCandidate, []model.SuppressionAuditRecord) {
	macros := map[string]string{}
	macroTokens := make(map[string][]macroAtom)
	unknownMacros := map[string]bool{}
	sources := project.SourceView()
	request.macroTypes = collectMacroAssignmentTypes(sources, requestSyntaxPolicy(request))
	if request.renameAmbiguous {
		if len(request.renameAlternatives) != 0 {
			request.renameAmbiguousTargets = nil
		}
		collectAmbiguousRenameHeaders(&request, sources)
	}
	texts := make([]string, len(sources))
	var previousHeaderDefines map[string]bool
	for i := range sources {
		texts[i] = sources[i].Text
	}
	builder := model.NewIRBuilder(texts)
	suppressed := make([]model.SuppressionAuditRecord, 0)
	orderPlan, knownFileOrder := buildMacroOrderPlan(request, sources)
	orderNeedsTaint := sourceOrderNeedsTaint(request, sources)
	if knownFileOrder && orderNeedsTaint {
		orderPlan, knownFileOrder = macroOrderPlan{}, false
	}
	replayedOrder := orderPlan.replay
	ambiguousFileOrder := !knownFileOrder && sourceOrderAmbiguous(request)
	if !knownFileOrder && orderNeedsTaint {
		ambiguousFileOrder = true
	}
	headerCount := 0
	for _, source := range sources {
		if strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			headerCount++
		}
	}
	if ambiguousFileOrder && headerCount > 1 {
		request.headerDefineLocations = make(map[string]model.Location)
		for name := range headerMacroNames(sources, request) {
			unknownMacros[name] = true
		}
	}
	files := project.Files()
	allHeadersUncertain := len(request.incompleteHeaders) != 0 && incompleteHeaderOrderAmbiguous(request, files)
	headerEnvironmentSet := false
	for i := range sources {
		if replayedOrder {
			if strings.EqualFold(filepath.Ext(sources[i].Path), ".erh") {
				setMacroEnvironment(macros, unknownMacros, orderPlan.entries[sources[i].Path])
			} else if !headerEnvironmentSet {
				setMacroEnvironment(macros, unknownMacros, orderPlan.final)
				headerEnvironmentSet = true
			}
		} else if ambiguousFileOrder && !headerEnvironmentSet && !strings.EqualFold(filepath.Ext(sources[i].Path), ".erh") {
			setMacroEnvironment(macros, unknownMacros, stableHeaderMacros(sources, request))
			headerEnvironmentSet = true
		} else if ambiguousFileOrder && i > 0 && strings.EqualFold(filepath.Ext(sources[i].Path), ".erh") {
			for name := range previousHeaderDefines {
				if _, exists := macros[name]; exists {
					unknownMacros[name] = true
				}
			}
		}
		source := &sources[i]
		if len(source.DecodingUncertainLines) != 0 && (len(macros) != 0 || len(unknownMacros) != 0) {
			source.DecodingAmbiguous = true
			source.DecodingUncertainLines = nil
			source.DecodingFunctionNames = nil
		}
		request.definedMacros = nil
		if ambiguousFileOrder && strings.EqualFold(filepath.Ext(source.Path), ".erh") {
			request.definedMacros = map[string]bool{}
			previousHeaderDefines = request.definedMacros
		}
		text := applyRenameSource(request, source.Text)
		headerAmbiguous := allHeadersUncertain || incompleteHeaderBefore(files, request.incompleteHeaders, source.Path)
		if !headerAmbiguous && !source.DecodingAmbiguous && !source.SourceSetAmbiguous && !source.LoaderEffectsOpaque {
			if len(macros) == 0 && len(unknownMacros) == 0 && strings.EqualFold(filepath.Ext(source.Path), ".erb") {
				text = applyRenamePredecessor(request, source.Text, text)
			}
			var unknown map[string]string
			if len(unknownMacros) != 0 {
				preprocessor := sourcePreprocessor{macros: macros, unknownMacros: unknownMacros, request: request}
				unknown = preprocessor.uncertainMacroMarkers(requestSyntaxPolicy(request))
			}
			text = applyAgreedRenameHeaders(request, source.Text, text, macros, unknown)
		}
		preprocessSourceFile := *source
		if headerAmbiguous {
			preprocessSourceFile.DecodingAmbiguous = true
			preprocessSourceFile.LoaderEffectsOpaque = true
		}
		var issues []model.DiagnosticCandidate
		var counts preprocessCounts
		source.Lines, source.Functions, source.Targets, issues, suppressed, source.GuardRegions = preprocessSource(preprocessSourceFile, text, macros, unknownMacros, builder, request, suppressed, macroTokens, &counts)
		source.RuntimeSettingSites, source.PreprocessingSites = counts.runtime, counts.preprocessing
		candidates = append(candidates, issues...)
	}
	reader := builder.Reader()
	for i := range sources {
		sources[i].IR = reader
	}
	if replayedOrder {
		setMacroEnvironment(macros, unknownMacros, orderPlan.final)
	}
	return project.WithFrontend(sources, macros), candidates, suppressed
}

func collectAmbiguousRenameHeaders(request *Request, sources []model.SourceFile) {
	policy := requestSyntaxPolicy(*request)
	var macros *macroEnvironment
	for _, source := range sources {
		partial, issues := LogicalLinesWithReplacementPolicy(source.Path, applyRenameSource(*request, source.Text), continuationReplacement(*request), policy)
		if len(issues) != 0 {
			request.renameUnknownTargets = true
		}
		alternatives := make([]map[uint32]string, len(request.renameAlternatives))
		for index, alternative := range request.renameAlternatives {
			lines, issues := LogicalLinesWithReplacementPolicy(source.Path, alternative.Apply(source.Text), continuationReplacement(*request), policy)
			if len(issues) != 0 || len(lines) != len(partial) {
				request.renameUnknownTargets = true
			}
			alternatives[index] = make(map[uint32]string, len(lines))
			for i, line := range lines {
				if i >= len(partial) || line.Line != partial[i].Line || line.EndLine != partial[i].EndLine {
					request.renameUnknownTargets = true
				}
				alternatives[index][line.Line] = line.Text
			}
		}
		for _, logical := range partial {
			line := strings.TrimSpace(logical.Text)
			function := strings.HasPrefix(line, "@")
			label := strings.HasPrefix(line, "$")
			if !sourceHasRenameTokens(line) {
				continue
			}
			statement := model.ParseStatementWithPolicy(line, policy)
			if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") && !strings.HasPrefix(line, "[[") ||
				sourceHasRenameTokens(statement.Command) {
				request.renameUnknownTargets = true
			}
			labelText := ""
			if label {
				labelText = "$_"
			}
			if len(request.renameAlternatives) == 0 {
				if strings.HasPrefix(line, "[[") {
					function, labelText = true, "$_"
				}
				request.renameUnknownTargets = request.renameUnknownTargets || function
			}
			for _, candidate := range alternatives {
				if text, ok := candidate[logical.Line]; ok {
					statement := model.ParseStatementWithPolicy(text, policy)
					if statement.Kind == model.StatementFunction {
						if macros == nil {
							environment := stableHeaderMacros(sources, *request)
							macros = &environment
							if len(request.incompleteHeaders) != 0 {
								request.renameUnknownTargets = true
							}
							for _, header := range sources {
								if strings.EqualFold(filepath.Ext(header.Path), ".erh") &&
									(header.DecodingAmbiguous || header.SourceSetAmbiguous || header.LoaderEffectsOpaque || sourceHasRenameTokens(applyRenameSource(*request, header.Text))) {
									request.renameUnknownTargets = true
								}
							}
						}
						context := MacroExpansionContext{Statement: statement, ExpandDeclarationNames: true,
							SyntaxPolicy: policy, SyntaxPolicyKnown: !syntaxPolicyUncertain(*request) && !syntaxCasePolicyUncertain(*request),
							OrdinalIgnoreCase: requestUsesOrdinalIgnoreCase(*request), CommonFold: requestUsesCommonFold(*request)}
						if len(macros.unknown) != 0 {
							markers := make(map[string]string, len(macros.unknown))
							for name := range macros.unknown {
								markers[name] = name + "__UNCERTAIN_MACRO"
							}
							if _, _, changed := ExpandStatementMacros(text, markers, context); changed {
								request.renameUnknownTargets = true
							}
						}
						expanded, cyclic, _ := ExpandStatementMacros(text, macros.values, context)
						if cyclic {
							request.renameUnknownTargets = true
						} else {
							statement = model.ParseStatementWithPolicy(expanded, policy)
						}
						if statement.Kind != model.StatementFunction || statement.Name == "" || sourceHasRenameTokens(text) || !context.SyntaxPolicyKnown {
							request.renameUnknownTargets = true
						} else {
							if request.renameAmbiguousTargets == nil {
								request.renameAmbiguousTargets = map[string]bool{}
							}
							request.renameAmbiguousTargets[renameFold(statement.Name)] = true
						}
					} else if statement.Kind == model.StatementLabel && statement.Name != "" && !sourceHasRenameTokens(text) {
						labelText = text
					} else if function {
						request.renameUnknownTargets = true
					}
				} else if function {
					request.renameUnknownTargets = true
				}
			}
			if labelText != "" {
				if request.renameLabelLines == nil {
					request.renameLabelLines = map[string]map[uint32]string{}
				}
				if request.renameLabelLines[source.Path] == nil {
					request.renameLabelLines[source.Path] = map[uint32]string{}
				}
				request.renameLabelLines[source.Path][logical.Line] = labelText
			}
		}
	}
}

func incompleteHeaderOrderAmbiguous(request Request, files []string) bool {
	if sourceOrderAmbiguous(request) {
		return true
	}
	headers := make([]model.SourceFile, 0)
	for _, path := range files {
		if strings.EqualFold(filepath.Ext(path), ".erh") {
			headers = append(headers, model.SourceFile{Path: path})
		}
	}
	return len(headers) > 1 && sourceOrderNeedsTaint(request, headers)
}

func incompleteHeaderBefore(files []string, incomplete map[string]bool, target string) bool {
	if len(incomplete) == 0 {
		return false
	}
	for _, path := range files {
		if path == target {
			return false
		}
		if incomplete[path] {
			return true
		}
	}
	return true
}

func setMacroEnvironment(values map[string]string, unknown map[string]bool, environment macroEnvironment) {
	clear(values)
	clear(unknown)
	maps.Copy(values, environment.values)
	maps.Copy(unknown, environment.unknown)
}

// sourceOrderAmbiguous reports whether file order can change cross-file macro
// visibility. A source order that cannot be reconstructed is never used as
// evidence for a cross-file expansion; same-file definitions remain exact.
func sourceOrderAmbiguous(request Request) bool {
	if !request.Runtime.Loaded {
		return false
	}
	engine := strings.ToLower(strings.TrimSpace(request.Engine))
	if engine == "" || engine == "common" {
		return true
	}
	if engine != "emuera-em" && engine != "emuera-1824" {
		return false
	}
	return request.Runtime.SortWithFilename != model.TriEnabled
}

func sourceOrderNeedsTaint(request Request, sources []model.SourceFile) bool {
	engine := strings.ToLower(strings.TrimSpace(request.Engine))
	if engine != "" && engine != "common" && engine != "emuera-em" && engine != "emuera-1824" {
		return false
	}
	if request.Runtime.SortWithFilename != model.TriEnabled {
		return false
	}
	caseInsensitive := engine == "emuera-1824"
	if engine == "common" {
		caseInsensitive = false
	}
	if request.Root == "" {
		return true
	}
	root := request.Root
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	var scanRoot string
	if info, err := os.Stat(root); err != nil {
		return true
	} else if !info.IsDir() {
		scanRoot = filepath.Dir(root)
	} else if discovered, _, err := sourceScanRootInfo(root); err != nil {
		return true
	} else {
		scanRoot = discovered
	}
	for _, source := range sources {
		relative, err := filepath.Rel(scanRoot, source.Path)
		if err != nil || !auditedPathOrder(relative, caseInsensitive) {
			return true
		}
	}
	return false
}

func auditedPathOrder(path string, caseInsensitive bool) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == filepath.Separator || r == '/' || r == '\\' })
	for index, part := range parts {
		if index == len(parts)-1 {
			extension := strings.ToLower(filepath.Ext(part))
			if extension != ".erb" && extension != ".erh" {
				return false
			}
			part = strings.TrimSuffix(part, filepath.Ext(part))
		}
		for _, r := range part {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				continue
			}
			if caseInsensitive && r >= 'A' && r <= 'Z' {
				continue
			}
			return false
		}
	}
	return true
}
