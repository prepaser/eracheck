package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func RuntimeStatementEvaluatesSource(source string) bool {
	command, _ := sourceCommand(source)
	if contract, ok := verifierCommandMetadata(command); ok && contract.ArgumentPolicy == "raw" && runtimePlainPrint(command) {
		return false
	}
	formatted, _ := runtimePrintFormCommand(command)
	if sourceContainsEvaluatedFormat(source) || formatted {
		return true
	}
	for _, name := range sourceCallNames(source) {
		if contract, ok := verifierMethodMetadata(key(name)); ok && runtimeEvaluatesSource(key(name), contract) {
			return true
		}
	}
	return false
}

func runtimePrintFormCommand(command string) (bool, bool) {
	if generatedOutput(command) {
		return true, true
	}
	return formattedOutput(command), false
}

func sourceContainsEvaluatedFormat(source string) bool {
	for i := 0; i < len(source); i++ {
		if !strings.HasPrefix(source[i:], `@"`) {
			if source[i] == '"' {
				for i++; i < len(source); i++ {
					if source[i] == '\\' {
						i++
					} else if source[i] == '"' {
						break
					}
				}
			}
			continue
		}
		for i += 2; i < len(source); i++ {
			switch source[i] {
			case '*', '+', '=', '/', '$':
				if i+2 < len(source) && source[i+1] == source[i] && source[i+2] == source[i] {
					return true
				}
			case '\\':
				if i+1 >= len(source) {
					return true
				}
				if source[i+1] == '@' {
					return true
				}
				i++
			case '"':
				goto next
			case '{', '%':
				return true
			case '\r', '\n', 0:
				return true
			}
		}
		return true
	next:
	}
	return false
}

// This verifier proves preservation, not the value produced by formatting.
type evaluatedSourceVerifier struct {
	witness          RuntimeStatementPreservationWitness
	fact             string
	pending          []RuntimeExpressionCallPreservationWitness
	occurrences      []runtimeSourceCallOccurrence
	occurrenceOK     bool
	callOrdinal      int
	strings          map[string]bool
	depth            int
	formDepth        int
	formattedBodies  map[string]string
	constructionOnly bool
	skippedCalls     []string
}

func verifyEvaluatedSourcePreservation(w RuntimeStatementPreservationWitness, source string, form bool) bool {
	var occurrences []runtimeSourceCallOccurrence
	occurrenceOK := false
	for _, call := range w.Calls {
		if call.Ref != nil {
			occurrences, occurrenceOK = runtimeSourceCallOccurrences(w.Source, w.NamePolicy, w.SyntaxPolicy, w.Profile)
			break
		}
	}
	v := evaluatedSourceVerifier{witness: w, fact: canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy),
		pending:     append([]RuntimeExpressionCallPreservationWitness(nil), w.Calls...),
		occurrences: occurrences, occurrenceOK: occurrenceOK, strings: map[string]bool{}}
	if form {
		end, ok := v.form(source, 0, false)
		for _, name := range v.skippedCalls {
			for i, call := range v.pending {
				if call.Ref == nil && v.witness.NamePolicy.Equal(NameFunctions, call.Target, name) {
					v.pending = append(v.pending[:i], v.pending[i+1:]...)
					break
				}
			}
		}
		return ok && end == len(source) && len(v.pending) == 0
	}
	return v.expressionList(source) && len(v.pending) == 0
}

func (v *evaluatedSourceVerifier) expressionList(source string) bool {
	for _, part := range splitSourceTopLevel(source, ',') {
		if !v.expression(part) {
			return false
		}
	}
	return strings.TrimSpace(source) != ""
}

func (v *evaluatedSourceVerifier) expression(source string) bool {
	if v.depth >= 32 {
		return false
	}
	v.depth++
	defer func() { v.depth-- }()
	if !v.constructionOnly {
		validator := *v
		validator.constructionOnly = true
		validator.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
		validator.formattedBodies = nil
		if !validator.expression(source) {
			return false
		}
	}
	normalized, formatted, ok := v.normalize(source)
	return ok && withSourceExpressionNamePolicy(normalized, v.witness.NamePolicy, v.witness.SyntaxPolicy, func(expr summaryExprRef) bool {
		if v.constructionOnly {
			return v.visit(expr, formatted)
		}
		scan := scanRuntimeSourceMutations(expr, v.fact, v.witness.NamePolicy, runtimeSourceMutationContext{
			rootCall: true, rootBuiltin: true, shadow: v.witness.FunctionShadowAuthority,
			requireShadow: v.witness.RequireFunctionShadowAuthority, allowUnknown: true,
			pruneConstants: !formatted, scope: statementEffectScope(v.witness),
		})
		if scan.overlaps || scan.unknown {
			return false
		}
		return v.visit(expr, formatted)
	})
}

func (v *evaluatedSourceVerifier) normalize(source string) (string, bool, bool) {
	var out strings.Builder
	start, formatted := 0, false
	var decoded string
	for i := 0; i < len(source); {
		if strings.HasPrefix(source[i:], `@"`) {
			if !formatted {
				decoded = syntax.DecodeString(source)
			}
			end, ok := formSyntax(source, i+2, true)
			if !ok {
				return "", false, false
			}
			validator := *v
			validator.constructionOnly = true
			validator.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
			validator.formattedBodies = nil
			body := source[i+2 : end-1]
			if last, valid := validator.form(body, 0, false); !valid || last != len(body) {
				return "", false, false
			}
			if v.formattedBodies == nil {
				v.formattedBodies = make(map[string]string)
			}
			marker := "__ERACHECK_FORMAT_" + strconv.Itoa(len(v.formattedBodies)) + "__"
			for strings.Contains(source, marker) || strings.Contains(decoded, marker) || v.formattedBodies[marker] != "" {
				marker += "_"
			}
			v.formattedBodies[marker] = source[i+2 : end-1]
			out.WriteString(source[start:i])
			out.WriteByte('"')
			out.WriteString(marker)
			out.WriteByte('"')
			i, start, formatted = end, end, true
		} else if source[i] == '"' {
			end, ok := sourceQuotedEnd(source, i+1)
			if !ok {
				return "", false, false
			}
			i = end
		} else {
			i++
		}
	}
	if !formatted {
		return source, false, true
	}
	out.WriteString(source[start:])
	return out.String(), true, true
}

func (v *evaluatedSourceVerifier) form(source string, start int, quoted bool) (int, bool) {
	if v.formDepth >= 32 {
		return start, false
	}
	v.formDepth++
	defer func() { v.formDepth-- }()
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"':
			if quoted {
				return i + 1, true
			}
		case '\\':
			if i+1 >= len(source) {
				return i, false
			}
			if source[i+1] == '@' {
				end, ok := v.conditional(source, i+2)
				if !ok {
					return i, false
				}
				i = end - 1
				continue
			}
			i++
		case '\n', '\r', 0:
			return i, false
		case '*', '+', '=', '/', '$':
			if i+2 < len(source) && source[i] == source[i+1] && source[i] == source[i+2] {
				return i, false
			}
		case '{', '%':
			close := byte('}')
			if source[i] == '%' {
				close = '%'
			}
			end, ok := evaluatedFragmentEnd(source, i+1, close)
			if !ok || !v.formField(source[i+1:end], source[i] == '{') {
				return i, false
			}
			i = end
		}
	}
	return len(source), !quoted
}

func (v *evaluatedSourceVerifier) formField(source string, numeric bool) bool {
	parts := splitSourceTopLevel(source, ',')
	if len(parts) == 0 || len(parts) > 3 || strings.TrimSpace(parts[0]) == "" {
		return false
	}
	want := "string"
	if numeric {
		want = "integer"
	}
	if !v.expression(parts[0]) || !v.formExpressionType(parts[0], want) {
		return false
	}
	if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
		return true
	}
	if !v.expression(parts[1]) || !v.formExpressionType(parts[1], "integer") {
		return false
	}
	if numeric && !v.constructionOnly {
		if width, known := formConstantCondition(parts[1]); known && int32(width) < 0 {
			return false
		}
	}
	return true
}

func (v *evaluatedSourceVerifier) formExpressionType(source, want string) bool {
	valid := false
	if !withSourceExpressionNamePolicy(source, v.witness.NamePolicy, v.witness.SyntaxPolicy, func(expression summaryExprRef) bool {
		actual := v.constructionArgumentType(expression)
		valid = actual == "" || actual == want || strings.HasPrefix(actual, want+"|")
		return true
	}) {
		return false
	}
	return valid
}

// conditional verifies Emuera's \@condition?left#right\@ form.  Both
// alternatives are checked because the condition normally depends on runtime
// state.  This deliberately requires preservation evidence for every possible
// branch; constant folding is not trusted to hide an unverified alternative.
func (v *evaluatedSourceVerifier) conditional(source string, start int) (int, bool) {
	question, ok := formDelimiter(source, start, '?')
	if !ok {
		return start, false
	}
	sharp, ok := formDelimiter(source, question+1, '#')
	if !ok {
		return start, false
	}
	end, ok := formConditionalClose(source, sharp+1)
	if !ok {
		return start, false
	}
	condition := strings.TrimSpace(source[start:question])
	if condition == "" || !v.expression(condition) || !v.formExpressionType(condition, "integer") {
		return start, false
	}
	left, right := source[question+1:sharp], source[sharp+1:end-2]
	if value, known := formConstantCondition(condition); known {
		selected := right
		inactive := left
		if value != 0 {
			selected, inactive = left, right
		}
		validator := *v
		validator.constructionOnly = true
		validator.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
		validator.formattedBodies = nil
		validator.skippedCalls = []string{}
		inactiveEnd, inactiveOK := validator.form(inactive, 0, false)
		inactiveOK = inactiveOK && inactiveEnd == len(inactive)
		skippedCalls := validator.skippedCalls
		validator = *v
		validator.constructionOnly = true
		validator.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
		validator.formattedBodies = nil
		selectedEnd, selectedConstructed := validator.form(selected, 0, false)
		selectedConstructed = selectedConstructed && selectedEnd == len(selected)
		_, selectedOK := v.form(selected, 0, false)
		if !selectedOK || !selectedConstructed || !inactiveOK {
			return start, false
		}
		v.skippedCalls = append(v.skippedCalls, skippedCalls...)
		return end, true
	}
	leftVerifier := *v
	leftVerifier.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
	if _, ok := leftVerifier.form(left, 0, false); !ok {
		return start, false
	}
	rightVerifier := *v
	rightVerifier.pending = append([]RuntimeExpressionCallPreservationWitness(nil), v.pending...)
	if _, ok := rightVerifier.form(right, 0, false); !ok {
		return start, false
	}
	v.pending = mergeFormPending(leftVerifier.pending, rightVerifier.pending)
	return end, true
}

func formConstantCondition(source string) (int, bool) {
	arena := summaryExprArena{}
	expression, ok := parseSummaryExpressionIn(&arena, strings.TrimSpace(source))
	if !ok {
		return 0, false
	}
	value, ok := evalSummaryExpression(expression, nil, nil)
	if !ok || !value.Constant() {
		return 0, false
	}
	return value.Min, true
}

func formSyntax(source string, start int, quoted bool) (int, bool) {
	return formSyntaxDepth(source, start, quoted, 0)
}

func formSyntaxDepth(source string, start int, quoted bool, depth int) (int, bool) {
	if depth >= 32 {
		return start, false
	}
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"':
			if quoted {
				return i + 1, true
			}
		case '\\':
			if i+1 >= len(source) {
				return i, false
			}
			if source[i+1] == '@' {
				end, ok := formSyntaxConditionalDepth(source, i+2, depth+1)
				if !ok {
					return i, false
				}
				i = end - 1
				continue
			}
			i++
		case '\n', '\r', 0:
			return i, false
		case '*', '+', '=', '/', '$':
			if i+2 < len(source) && source[i] == source[i+1] && source[i] == source[i+2] {
				return i, false
			}
		case '{', '%':
			close := byte('}')
			if source[i] == '%' {
				close = '%'
			}
			end, ok := evaluatedFragmentEnd(source, i+1, close)
			if !ok || !formSyntaxExpression(source[i+1:end]) {
				return i, false
			}
			i = end
		}
	}
	return len(source), !quoted
}

func formSyntaxExpression(source string) bool {
	for _, part := range splitSourceTopLevel(source, ',') {
		arena := summaryExprArena{}
		if _, ok := parseSummaryExpressionIn(&arena, strings.TrimSpace(part)); !ok {
			return false
		}
	}
	return strings.TrimSpace(source) != ""
}

func formSyntaxConditionalDepth(source string, start, depth int) (int, bool) {
	if depth >= 32 {
		return start, false
	}
	question, ok := formDelimiterDepth(source, start, '?', depth+1)
	if !ok || !formSyntaxExpression(source[start:question]) {
		return start, false
	}
	sharp, ok := formDelimiterDepth(source, question+1, '#', depth+1)
	if !ok {
		return start, false
	}
	end, ok := formConditionalClose(source, sharp+1)
	if !ok {
		return start, false
	}
	if _, ok := formSyntaxDepth(source[question+1:sharp], 0, false, depth+1); !ok {
		return start, false
	}
	if _, ok := formSyntaxDepth(source[sharp+1:end-2], 0, false, depth+1); !ok {
		return start, false
	}
	return end, true
}

// formDelimiter finds a top-level delimiter while preserving quoted strings,
// parenthesized expressions, and nested conditional forms.
func formDelimiter(source string, start int, delimiter byte) (int, bool) {
	return formDelimiterDepth(source, start, delimiter, 0)
}

func formDelimiterDepth(source string, start int, delimiter byte, depth int) (int, bool) {
	if depth >= 32 {
		return 0, false
	}
	parenDepth := 0
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"':
			end, ok := sourceQuotedEnd(source, i+1)
			if !ok {
				return 0, false
			}
			i = end - 1
		case '\\':
			if i+1 >= len(source) {
				return 0, false
			}
			if source[i+1] == '@' {
				end, ok := formConditionalEndDepth(source, i+2, depth+1)
				if !ok {
					return 0, false
				}
				i = end - 1
			} else {
				i++
			}
		case '(':
			parenDepth++
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return 0, false
			}
		default:
			if source[i] == delimiter && parenDepth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func formConditionalEndDepth(source string, start, depth int) (int, bool) {
	if depth >= 32 {
		return 0, false
	}
	question, ok := formDelimiterDepth(source, start, '?', depth+1)
	if !ok {
		return 0, false
	}
	sharp, ok := formDelimiterDepth(source, question+1, '#', depth+1)
	if !ok {
		return 0, false
	}
	return formConditionalClose(source, sharp+1)
}

func formConditionalClose(source string, start int) (int, bool) {
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"':
			end, ok := sourceQuotedEnd(source, i+1)
			if !ok {
				return 0, false
			}
			i = end - 1
		case '\\':
			if i+1 >= len(source) {
				return 0, false
			}
			if source[i+1] == '@' {
				return i + 2, true
			}
			i++
		default:
		}
	}
	return 0, false
}

func mergeFormPending(left, right []RuntimeExpressionCallPreservationWitness) []RuntimeExpressionCallPreservationWitness {
	// The same call may occur in mutually exclusive branches.  Keep the
	// multiset intersection, which accounts for the maximum number of calls a
	// single execution can evaluate.
	used := make([]bool, len(right))
	merged := make([]RuntimeExpressionCallPreservationWitness, 0, len(left))
	for _, call := range left {
		for i, candidate := range right {
			if used[i] || candidate.Target != call.Target || candidate.Token != call.Token || candidate.Ref != call.Ref {
				continue
			}
			used[i] = true
			merged = append(merged, call)
			break
		}
	}
	return merged
}

func evaluatedFragmentEnd(source string, start int, close byte) (int, bool) {
	depth := 0
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"':
			end, ok := sourceQuotedEnd(source, i+1)
			if !ok {
				return 0, false
			}
			i = end - 1
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return 0, false
			}
		default:
			if source[i] == close && depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func skippedRuntimeSourceCallCount(expr summaryExprRef, depth int) (int, bool) {
	if !expr.valid() || depth >= 32 {
		return 0, false
	}
	count := 0
	if expr.node().kind == sourceCall {
		count++
	}
	for _, child := range runtimeSelectorBindingChildren(expr) {
		nested, ok := skippedRuntimeSourceCallCount(child, depth+1)
		if !ok {
			return 0, false
		}
		count += nested
	}
	return count, true
}

func (v *evaluatedSourceVerifier) visit(expr summaryExprRef, formatted bool) bool {
	node := expr.node()
	if node.kind == sourceString {
		if body, ok := v.formattedBodies[expr.symbol()]; ok {
			end, valid := v.form(body, 0, false)
			return valid && end == len(body)
		}
	}
	currentOrdinal := v.callOrdinal
	metadata := false
	if node.kind == sourceCall {
		v.callOrdinal++
		metadata = runtimeMetadataReferenceCall(v.witness, expr)
	}
	if node.kind == sourceArray {
		if _, system := summarySystemVariable(expr.symbol()); !system {
			if _, declared := runtimeMutationDeclarationWithPolicy(expr.symbol(), v.witness.Declarations, v.witness.NamePolicy); !declared {
				return false
			}
		}
	}
	children := [3]summaryExprID{node.left, node.right, node.third}
	var skipped [3]bool
	if !v.constructionOnly && (node.kind == sourceBinary || node.kind == sourceConditional) && node.left != 0 {
		left := expr.child(node.left)
		if value, known := evalSummaryExpression(left, nil, nil); known && value.Constant() {
			if node.kind == sourceConditional {
				if value.Min == 0 {
					skipped[1] = true
				} else {
					skipped[2] = true
				}
			} else if _, skip := syntax.ShortCircuit(expr.symbol(), value); skip {
				skipped[1] = true
			}
		}
	}
	for index, child := range children {
		if child == 0 {
			continue
		}
		if skipped[index] {
			count, ok := skippedRuntimeSourceCallCount(expr.child(child), 0)
			if !ok {
				return false
			}
			v.callOrdinal += count
			continue
		}
		if !v.visit(expr.child(child), formatted) {
			return false
		}
	}
	for i := 0; i < int(node.count); i++ {
		if metadata && i == 0 {
			count, ok := skippedRuntimeSourceCallCount(expr.arg(i), 0)
			if !ok {
				return false
			}
			v.callOrdinal += count
			continue
		}
		if !v.visit(expr.arg(i), formatted) {
			return false
		}
	}
	if node.kind != sourceCall {
		return node.kind != sourceInvalid
	}
	name := expr.symbol()
	canonical := key(name)
	contract, builtin := verifierMethodContractAnyRuntime(canonical, int(node.count))
	builtin = builtin && v.witness.NamePolicy.Equal(NameFunctions, name, canonical) && !runtimeStatementFunctionShadowed(v.witness, name)
	if v.constructionOnly {
		_, known := verifierMethodMetadata(canonical)
		if !known || !v.witness.NamePolicy.Equal(NameFunctions, name, canonical) || runtimeStatementFunctionShadowed(v.witness, name) {
			if v.skippedCalls != nil {
				v.skippedCalls = append(v.skippedCalls, name)
			}
			return true
		}
		if !builtin {
			return false
		}
		actual := make([]string, node.count)
		for i := range actual {
			actual[i] = v.constructionArgumentType(expr.arg(i))
		}
		if (canonical == "XML_GET" || canonical == "XML_GET_BYNAME") && len(actual) > 2 && actual[2] == "string|variable" {
			actual[2] = ""
		}
		if v.witness.profileBound {
			if len(contracts.ApplicableVerifierContracts(canonical, VerifierMethodKind, v.witness.Profile, int(node.count), actual)) == 0 {
				return false
			}
		} else if len(contracts.ApplicableVerifierContracts(canonical, VerifierMethodKind, EngineEmueraEM, int(node.count), actual)) == 0 &&
			len(contracts.ApplicableVerifierContracts(canonical, VerifierMethodKind, EngineEmuera1824, int(node.count), actual)) == 0 {
			return false
		}
		if v.witness.profileBound {
			if _, ok := verifierContractForCall(canonical, VerifierMethodKind, v.witness.Profile, int(node.count)); !ok {
				return false
			}
		}
		return contract.Disposition == "modeled" && runtimeStatementArity(contract, int(node.count))
	}
	if !builtin {
		var occurrence *runtimeSourceCallOccurrence
		if v.occurrenceOK && currentOrdinal < len(v.occurrences) {
			candidate := v.occurrences[currentOrdinal]
			if key(candidate.Target) == name {
				occurrence = &candidate
			}
		}
		index := runtimeStatementCallWitnessForOccurrence(v.pending, name, v.fact, occurrence, v.witness.Source, statementEffectScope(v.witness), v.witness.NamePolicy)
		if index < 0 {
			return false
		}
		v.pending = append(v.pending[:index], v.pending[index+1:]...)
		return true
	}
	name = canonical
	if conflict, handled := runtimeFormattedOutputConflict(v.witness, v.fact, name, expr); handled {
		if (name == "CHKDATA" || name == "CHKCHARADATA" || name == "FIND_CHARADATA" || name == "HTML_SUBSTRING") && (contract.Effect != "engine" || contract.Transfer != "results-write") {
			return false
		}
		if v.witness.profileBound {
			if _, ok := verifierContractForCall(name, VerifierMethodKind, v.witness.Profile, int(node.count)); !ok {
				return false
			}
		}
		return !conflict && contract.Disposition == "modeled" && runtimeStatementArity(contract, int(node.count))
	}
	if contract.Disposition != "modeled" || !runtimeStatementArity(contract, int(node.count)) ||
		contract.Transfer == "variable-write" || len(contract.MutationTargets) != 0 ||
		runtimeStatementContractOverlaps(contract, v.fact, statementEffectScope(v.witness)) && !runtimeOutputSelectorMethodPreserves(v.witness.Source, v.fact, contract) &&
			!runtimeMethodPreservesFact(name, v.fact, contract, v.witness.NamePolicy) {
		return false
	}
	if !runtimeEvaluatesSource(name, contract) {
		return true
	}
	if formatted || node.count != 1 {
		return false
	}
	argument := expr.arg(0)
	if argument.node().kind == sourceIdentifier {
		switch name {
		case "STRFORM":
			return v.dynamicString(argument.symbol())
		case "GETVAR", "GETVARS":
			literal, ok := v.dynamicStringValue(argument.symbol())
			if !ok {
				return false
			}
			target := runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(literal, v.witness.NamePolicy, v.witness.SyntaxPolicy)
			stringTarget, known := runtimeNamedVariableReadString(target, v.witness.Declarations, v.witness.NamePolicy)
			return target != "" && known && stringTarget == (contract.NamedVariable == "read-string")
		}
	}
	if argument.node().kind != sourceString {
		return false
	}
	literal := argument.symbol()
	if name == "STRFORM" {
		_, ok := v.form(literal, 0, false)
		return ok
	}
	target := runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(literal, v.witness.NamePolicy, v.witness.SyntaxPolicy)
	stringTarget, known := runtimeNamedVariableReadString(target, v.witness.Declarations, v.witness.NamePolicy)
	return target != "" && known && stringTarget == (contract.NamedVariable == "read-string")
}

func (v *evaluatedSourceVerifier) constructionArgumentType(arg summaryExprRef) string {
	if !arg.valid() {
		return ""
	}
	if value, known := evalSummaryExpression(arg, nil, nil); known {
		switch value.Kind {
		case StringValue:
			return "string"
		case IntegerValue:
			return "integer"
		}
	}
	switch arg.node().kind {
	case sourceIdentifier, sourceArray:
		name := arg.symbol()
		if info, ok := runtimeMutationDeclarationWithPolicy(name, v.witness.Declarations, v.witness.NamePolicy); ok {
			if info.stringValue {
				return "string|variable"
			}
			return "integer|variable"
		}
		if !runtimeMutationHasDeclarationWithPolicy(name, v.witness.Declarations, v.witness.NamePolicy) {
			if spec, ok := summarySystemVariableWithPolicy(name, v.witness.NamePolicy); ok {
				if spec.stringValue {
					return "string|variable"
				}
				return "integer|variable"
			}
		}
	case sourceCall:
		name := key(arg.symbol())
		if !v.witness.NamePolicy.Equal(NameFunctions, arg.symbol(), name) || runtimeStatementFunctionShadowed(v.witness, arg.symbol()) {
			return ""
		}
		if _, ok := verifierMethodContractAnyRuntime(name, int(arg.node().count)); !ok {
			return ""
		}
		switch contracts.MethodReturnTypes[name] {
		case contracts.StateResultString:
			return "string"
		case contracts.StateResultInteger:
			return "integer"
		}
	}
	return ""
}

func (v *evaluatedSourceVerifier) dynamicString(name string) bool {
	literal, ok := v.dynamicStringValue(name)
	if !ok {
		return false
	}
	_, ok = v.form(literal, 0, false)
	return ok
}

func (v *evaluatedSourceVerifier) dynamicStringValue(name string) (string, bool) {
	target := runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(name, v.witness.NamePolicy, v.witness.SyntaxPolicy)
	if target == "" || v.strings[target] {
		return "", false
	}
	for _, candidate := range v.witness.StringFacts {
		if runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(candidate.Name, v.witness.NamePolicy, v.witness.SyntaxPolicy) != target ||
			candidate.Lineage.Value.Kind != StringValue || candidate.UseNode < 0 ||
			candidate.UseNode >= len(candidate.Lineage.CFG.Nodes) ||
			v.witness.SourceDigest == "" || RuntimeSourceDigest(candidate.Lineage.CFG) != v.witness.SourceDigest ||
			candidate.UseNode != v.witness.SourceNode || candidate.Lineage.Node != v.witness.SourceNode ||
			strings.TrimSpace(candidate.Lineage.CFG.Nodes[candidate.UseNode].Source) != strings.TrimSpace(v.witness.Source) {
			continue
		}
		if !runtimeStringFactLineageSafe(candidate, v.witness.NamePolicy, v.witness.SyntaxPolicy) {
			continue
		}
		v.strings[target] = true
		verified := VerifyRuntimeFactLineage(candidate.Lineage)
		delete(v.strings, target)
		if verified {
			return candidate.Lineage.Value.Text, true
		}
	}
	return "", false
}

func runtimeStringFactLineageSafe(candidate RuntimeStringFactWitness, policy NamePolicy, syntax SyntaxPolicy) bool {
	if candidate.Name == "" || candidate.Lineage.Fact == "" || candidate.Lineage.Value.Kind != StringValue {
		return false
	}
	if runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(candidate.Name, policy, syntax) != canonicalRuntimeFactLineageWithPolicy(candidate.Lineage.Fact, policy) {
		return false
	}
	for _, transition := range candidate.Lineage.Transitions {
		if transition.PreserveStatement != nil && len(transition.PreserveStatement.StringFacts) != 0 {
			return false
		}
	}
	return true
}
