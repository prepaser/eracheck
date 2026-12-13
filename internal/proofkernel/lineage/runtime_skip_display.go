package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	syntax2 "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type runtimeSkipState uint8

const (
	runtimeSkipUnknown runtimeSkipState = iota
	runtimeSkipOff
	runtimeSkipOn
)

func runtimeSourceSkipStateForFunction(function engine.SummaryFunction, source string, policy NamePolicy, syntax SyntaxPolicy) runtimeSkipState {
	key := trimSyntaxSpace(source, syntax)
	count := 0
	for _, node := range function.CFG.Nodes {
		if trimSyntaxSpace(node.Source, syntax) == key {
			count++
		}
	}
	if count != 1 {
		return runtimeSkipUnknown
	}
	return runtimeSourceSkipStates(function, policy, syntax)[key]
}

func runtimeSourceSkipStates(function engine.SummaryFunction, policy NamePolicy, syntax SyntaxPolicy) map[string]runtimeSkipState {
	states := runtimeSourceSkipStatesByIndex(function, policy, syntax)
	return runtimeSourceSkipStateMap(function, states, syntax)
}

func runtimeSourceSkipStateMap(function engine.SummaryFunction, states []runtimeSkipState, syntax SyntaxPolicy) map[string]runtimeSkipState {
	if states == nil {
		return nil
	}
	result := make(map[string]runtimeSkipState, len(states))
	duplicates := make(map[string]bool)
	for index, state := range states {
		key := trimSyntaxSpace(function.CFG.Nodes[index].Source, syntax)
		if _, exists := result[key]; exists || duplicates[key] {
			delete(result, key)
			duplicates[key] = true
		} else {
			result[key] = state
		}
	}
	return result
}

func runtimeSourceSkipStatesByIndex(function engine.SummaryFunction, policy NamePolicy, syntax SyntaxPolicy) []runtimeSkipState {
	depth := 0
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return nil
		}
		if !line.Active {
			continue
		}
		command, _ := sourceCommandWithPolicy(line.Source, syntax)
		switch command {
		case "NOSKIP":
			depth++
			if depth != 1 {
				return nil
			}
		case "ENDNOSKIP":
			if depth != 1 {
				return nil
			}
			depth--
		}
	}
	if depth != 0 || len(function.CFG.Nodes) == 0 {
		return nil
	}
	graph := engine.Compile(function.CFG)
	if graph == nil {
		return nil
	}
	offsets, targets, nonReturning := graph.CSR()
	if len(offsets) < len(function.CFG.Nodes)+1 {
		return nil
	}
	// Each bit represents one possible pair of skipPrint and saved skip.
	states := make([]uint8, len(offsets)-1)
	states[0] = 15
	work := []int{0}
	terminal := make(map[string]bool)
	initialIf := -1
	initialTruth, initialKnown := false, false
	for index, node := range function.CFG.Nodes {
		command, _ := sourceCommandWithPolicy(node.Source, syntax)
		if command == "IF" {
			initialIf = index
			initialTruth, initialKnown = runtimeSourceInitialCondition(function, index, policy, syntax)
			break
		}
	}
	for len(work) > 0 {
		index := work[len(work)-1]
		work = work[:len(work)-1]
		if index >= len(function.CFG.Nodes) || index >= len(nonReturning) || nonReturning[index] {
			continue
		}
		source := function.CFG.Nodes[index].Source
		if strings.Contains(source, "(") {
			fault, known := terminal[source]
			if !known {
				fault = engine.LiteralAssignmentCallCannotReturn(function, index)
				terminal[source] = fault
			}
			if fault {
				continue
			}
		}
		out := runtimeSkipTransfer(states[index], function.CFG.Nodes[index].Source, policy, syntax)
		if offsets[index] > offsets[index+1] || offsets[index+1] > uint32(len(targets)) {
			return nil
		}
		for _, next := range targets[offsets[index]:offsets[index+1]] {
			if index == initialIf && initialKnown && initialTruth != (int(next) == index+1) {
				continue
			}
			if int(next) >= len(states) {
				return nil
			}
			merged := states[next] | out
			if merged != states[next] {
				states[next] = merged
				work = append(work, int(next))
			}
		}
	}
	result := make([]runtimeSkipState, len(function.CFG.Nodes))
	for at := range result {
		switch states[at] {
		case 1, 4, 5:
			result[at] = runtimeSkipOff
		case 2, 8, 10:
			result[at] = runtimeSkipOn
		}
	}
	return result
}

func runtimeSourceInitialCondition(function engine.SummaryFunction, at int, policy NamePolicy, syntax SyntaxPolicy) (bool, bool) {
	if at < 0 || at >= len(function.CFG.Nodes) {
		return false, false
	}
	command, operand := sourceCommandWithPolicy(function.CFG.Nodes[at].Source, syntax)
	if command != "IF" || at+1 >= len(function.CFG.Nodes) {
		return false, false
	}
	next, _ := sourceCommandWithPolicy(function.CFG.Nodes[at+1].Source, syntax)
	if next == "ELSE" || next == "ELSEIF" || next == "ENDIF" {
		return false, false
	}
	name := ""
	if !withSourceExpressionNamePolicy(operand, policy, syntax, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		name = expression.symbol()
		return true
	}) {
		return false, false
	}
	var declarations []MutationDeclaration
	for _, node := range function.CFG.Nodes[:at] {
		command, operand := sourceCommandWithPolicy(node.Source, syntax)
		if command == "#DIM" {
			declarations = append(declarations, MutationDeclaration{Name: strings.TrimSpace(operand), Source: node.Source})
		}
	}
	if !simpleNestedDeclaration(name, declarations, policy, syntax, false) {
		return false, false
	}
	var value Value
	found := false
	for _, node := range function.CFG.Nodes[:at] {
		text := trimSyntaxSpace(node.Source, syntax)
		if text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "@") || strings.HasPrefix(text, ";") {
			continue
		}
		left, right, operator, assigned := summarySourceAssignmentParts(text)
		if !assigned || operator != "=" || !simpleNestedDeclaration(left, declarations, policy, syntax, false) {
			return false, false
		}
		next, literal := runtimeFactLiteral(right)
		if !literal || next.Kind != IntegerValue || !next.Constant() {
			return false, false
		}
		if policy.Equal(NameVariables, left, name) {
			value, found = next, true
		}
	}
	return value.Min != 0, found
}

func runtimeSkipTransfer(states uint8, source string, policy NamePolicy, syntax SyntaxPolicy) uint8 {
	command, operands := sourceCommandWithPolicy(source, syntax)
	if states != 0 && states&^uint8(10) == 0 && runtimeSkippedPurePrint(command, operands, policy, syntax) {
		return states
	}
	on := false
	switch command {
	case "SKIPDISP":
		known := runtimeSkipPureExpression(operands, policy, syntax) && withSourceExpressionNamePolicy(operands, policy, syntax, func(expression summaryExprRef) bool {
			value, ok := evalCompactSourceConstant(expression)
			if !ok || !value.Constant() || value.Kind != IntegerValue {
				return false
			}
			on = value.Min != 0
			return true
		})
		if !known {
			return 15
		}
	case "NOSKIP", "ENDNOSKIP":
		if trimSyntaxSpace(operands, syntax) != "" {
			return 15
		}
	default:
		if runtimeSkipStatementMayChange(source, policy, syntax) {
			return 15
		}
		return states
	}
	var result uint8
	for state := range 4 {
		if states&(1<<state) == 0 {
			continue
		}
		next := state
		switch command {
		case "SKIPDISP":
			next &^= 1
			if on {
				next |= 1
			}
		case "NOSKIP":
			next = (state & 1) << 1
		case "ENDNOSKIP":
			if state&2 != 0 {
				next |= 1
			}
		}
		result |= 1 << next
	}
	return result
}

func runtimeSkippedPurePrint(command, operands string, policy NamePolicy, syntax SyntaxPolicy) bool {
	switch {
	case formattedOutput(command):
		fragments, ok := syntax2.GuardedFormatFragments(operands)
		if !ok {
			return false
		}
		for _, fragment := range fragments {
			parts, ok := syntax2.SplitTopLevel(fragment.Source)
			if !ok || len(parts) == 0 || len(parts) > 3 {
				return false
			}
			if len(parts) == 3 && !policy.Equal(NameVariables, trimSyntaxSpace(parts[2], syntax), "LEFT") && !policy.Equal(NameVariables, trimSyntaxSpace(parts[2], syntax), "RIGHT") {
				return false
			}
			if len(parts) >= 2 && !withSourceExpressionNamePolicy(parts[1], policy, syntax, func(expression summaryExprRef) bool {
				value, ok := evalCompactSourceConstant(expression)
				return ok && value.Kind == IntegerValue && value.Constant() && value.Min >= 0 && int64(value.Min) <= 2147483647
			}) {
				return false
			}
			if !withSourceExpressionNamePolicy(parts[0], policy, syntax, func(expression summaryExprRef) bool {
				if fragment.String {
					return expression.node().kind == sourceString
				}
				return runtimeSkipNumericExpression(expression)
			}) {
				return false
			}
		}
		return true
	case valueOutput(command), stringOutput(command), generatedOutput(command):
	default:
		return false
	}
	return withSourceExpressionNamePolicy(operands, policy, syntax, func(expression summaryExprRef) bool {
		if (stringOutput(command) || generatedOutput(command)) && expression.node().kind == sourceCall && expression.node().count == 1 && policy.Equal(NameFunctions, expression.symbol(), "TOSTR") {
			expression = expression.arg(0)
		}
		return runtimeSkipNumericExpression(expression)
	})
}

func runtimeSkipStatementMayChange(source string, policy NamePolicy, syntax SyntaxPolicy) bool {
	text := trimSyntaxSpace(source, syntax)
	if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "$") {
		return false
	}
	if strings.Contains(text, `@"`) {
		return true
	}
	command, operands := sourceCommandWithPolicy(text, syntax)
	if valueOutput(command) {
		args, ok := syntax2.SplitTopLevel(operands)
		if !ok || len(args) == 0 {
			return true
		}
		for _, arg := range args {
			if !runtimeSkipPureExpression(arg, policy, syntax) {
				return true
			}
		}
		return false
	}
	switch command {
	case "ELSE", "ENDIF", "CASEELSE", "ENDSELECT", "DO", "LOOP", "WEND", "REND", "NEXT", "BREAK", "CONTINUE":
		return trimSyntaxSpace(operands, syntax) != ""
	case "IF", "ELSEIF", "SIF", "WHILE", "REPEAT", "SELECTCASE":
		return !runtimeSkipPureExpression(operands, policy, syntax)
	case "DT_COLUMN_OPTIONS":
		args, ok := syntax2.SplitTopLevel(operands)
		if !ok || len(args) < 4 || len(args)%2 != 0 || !runtimeSkipPureExpression(args[0], policy, syntax) || !runtimeSkipPureExpression(args[1], policy, syntax) {
			return true
		}
		for index := 2; index < len(args); index += 2 {
			if !strings.EqualFold(trimSyntaxSpace(args[index], syntax), "DEFAULT") || !runtimeSkipPureExpression(args[index+1], policy, syntax) {
				return true
			}
		}
		return false
	case "DT_CREATE", "DT_RELEASE":
		return !runtimeSkipPureExpression(operands, policy, syntax)
	}
	if left, right, operator, ok := summarySourceAssignmentParts(text); ok && !runtimeStatementCommand(command) {
		return operator != "=" && operator != "'=" || !runtimeSkipPureExpression(left, policy, syntax) || !runtimeSkipPureExpression(right, policy, syntax)
	}
	return true
}

func runtimeSkipPureExpression(source string, policy NamePolicy, syntax SyntaxPolicy) bool {
	if trimSyntaxSpace(source, syntax) == "" || strings.Contains(source, `@"`) {
		return false
	}
	return withSourceExpressionNamePolicy(source, policy, syntax, func(root summaryExprRef) bool {
		var visit func(summaryExprRef) bool
		visit = func(expression summaryExprRef) bool {
			if !expression.valid() {
				return false
			}
			node := expression.node()
			if node.kind == sourceCall || node.kind == sourceInvalid {
				return false
			}
			for _, child := range runtimeSelectorBindingChildren(expression) {
				if !visit(child) {
					return false
				}
			}
			return true
		}
		return visit(root)
	})
}

func runtimeSkippedNestedPrintPreserves(w RuntimeStatementPreservationWitness, identity string) bool {
	if w.Authority == nil || !w.Authority.Valid() || w.FunctionShadowAuthority == nil || w.FunctionOwner == "" || identity == "" ||
		w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) || w.FunctionShadowAuthority.Shadows("ABS", w.NamePolicy) || strings.ContainsAny(w.Fact, ":@$") {
		return false
	}
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	commandContract, ok := verifierContractForCall(command, VerifierCommandKind, w.Profile, 1)
	if !valueOutput(command) || !ok || commandContract.Disposition != "modeled" || commandContract.Effect != "engine" || commandContract.Transfer != "none" || len(commandContract.MutationTargets) != 0 {
		return false
	}
	contract, ok := verifierContractForCall("ABS", VerifierMethodKind, w.Profile, 1)
	if !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
		return false
	}
	if !withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceCall || node.count != 1 || !w.NamePolicy.Equal(NameFunctions, expression.symbol(), "ABS") {
			return false
		}
		arg := expression.arg(0)
		if !arg.valid() || arg.node().kind != sourceUnary {
			return false
		}
		switch arg.symbol() {
		case "++", "--", "++post", "--post":
		default:
			return false
		}
		target := arg.child(arg.node().left)
		return target.valid() && target.node().kind == sourceIdentifier && w.NamePolicy.Equal(NameVariables, target.symbol(), w.Fact)
	}) || !simpleNestedDeclaration(w.Fact, w.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
		return false
	}
	witness := RuntimeFactWitness{
		Source: w.Source, Fact: w.Fact, Target: w.Fact, NamePolicy: w.NamePolicy, SyntaxPolicy: w.SyntaxPolicy,
		FunctionOwner: w.FunctionOwner, FunctionIdentity: identity, NestedIncrement: &RuntimeNestedIncrementWitness{Statement: w},
	}
	function, authenticated := nestedIncrementSourceAuthenticated(witness, "")
	return authenticated && runtimeSourceSkipStateForFunction(function, w.Source, w.NamePolicy, w.SyntaxPolicy) == runtimeSkipOn
}

func runtimeSkippedDirectIncrementPreserves(w RuntimeStatementPreservationWitness) bool {
	if w.outputCFG == nil || w.Authority == nil || !w.Authority.Valid() || w.functionIdentity == "" ||
		sourceSkipStateForOccurrence(*w.outputCFG, w.SourceNode, w.Source) != runtimeSkipOn {
		return false
	}
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if !valueOutput(command) {
		return false
	}
	parts, ok := syntax2.SplitTopLevel(operands)
	if !ok || len(parts) == 0 {
		return false
	}
	found := false
	for _, part := range parts {
		if !withSourceExpressionNamePolicy(part, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			switch expression.node().kind {
			case sourceInteger:
				return true
			case sourceUnary:
				switch expression.symbol() {
				case "++", "--", "++post", "--post":
				default:
					return false
				}
				target := expression.child(expression.node().left)
				if !target.valid() || target.node().kind != sourceIdentifier ||
					!w.NamePolicy.Equal(NameVariables, target.symbol(), w.Fact) ||
					!simpleNestedDeclaration(target.symbol(), w.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
					return false
				}
				found = true
				return true
			case sourceCall:
				return runtimeSkippedUserCallConstructionSafe(w, expression)
			}
			return false
		}) {
			return false
		}
	}
	return found
}

func runtimeSkippedUserCallConstructionSafe(w RuntimeStatementPreservationWitness, call summaryExprRef) bool {
	if w.FunctionShadowAuthority == nil || !engine.ProofFunctionShadowCompatible(*w.outputCFG, w.FunctionShadowAuthority) ||
		!w.FunctionShadowAuthority.Shadows(call.symbol(), w.NamePolicy) {
		return false
	}
	name, ok := w.NamePolicy.Normalize(NameFunctions, call.symbol())
	if !ok {
		return false
	}
	if len(LookupVerifierContracts(name, VerifierMethodKind)) != 0 &&
		(!w.NamePolicy.Equal(NameFunctions, name, "RAND") || call.node().count != 1) {
		return false
	}
	kinds, method, ok := engine.SourceCallSignature(w.Authority, name)
	if !ok || !method || len(kinds) != int(call.node().count) {
		return false
	}
	for i, kind := range kinds {
		arg := call.arg(i)
		if kind != IntegerValue || !arg.valid() || arg.node().kind != sourceInteger {
			return false
		}
	}
	return true
}

func runtimeSkippedFormattedCallPreserves(w RuntimeStatementPreservationWitness) bool {
	if w.outputCFG == nil || w.Authority == nil || !w.Authority.Valid() || w.functionIdentity == "" || w.FunctionOwner == "" ||
		w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) {
		return false
	}
	owner, ok := callSiteFunctionOwner(w.functionIdentity, w.NamePolicy)
	if !ok || !w.NamePolicy.Equal(NameFunctions, owner, w.FunctionOwner) {
		return false
	}
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if !formattedOutput(command) && !generatedOutput(command) || !outputCommandAvailable(command, w.Profile, 1) || sourceSkipStateForOccurrence(*w.outputCFG, w.SourceNode, w.Source) != runtimeSkipOn {
		return false
	}
	if generatedOutput(command) {
		if w.FunctionShadowAuthority == nil || !engine.ProofFunctionShadowCompatible(*w.outputCFG, w.FunctionShadowAuthority) || w.FunctionShadowAuthority.Shadows("TOSTR", w.NamePolicy) {
			return false
		}
		contract, ok := verifierContractForCall("TOSTR", VerifierMethodKind, w.Profile, 1)
		if !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
			return false
		}
		if !withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			return expression.node().kind == sourceCall && expression.node().count == 1 && w.NamePolicy.Equal(NameFunctions, expression.symbol(), "TOSTR") && runtimeSkipNumericExpression(expression.arg(0))
		}) {
			return false
		}
		return true
	}
	operands = trimSyntaxSpace(operands, w.SyntaxPolicy)
	if len(operands) < 3 || operands[0] != '{' || operands[len(operands)-1] != '}' {
		return false
	}
	if !withSourceExpressionNamePolicy(operands[1:len(operands)-1], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceCall || expression.node().count != 0 {
			return false
		}
		if _, builtin := verifierContractForCall(expression.symbol(), VerifierMethodKind, w.Profile, 0); builtin {
			return false
		}
		callee, _, ok := engine.CurrentCallee(w.Authority, expression.symbol())
		return ok && callee.ReturnDirective == "#FUNCTION" && len(callee.Parameters) == 0
	}) {
		return false
	}
	return true
}

func runtimeSkipNumericExpression(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger, sourceIdentifier:
		return true
	case sourceUnary:
		switch expression.symbol() {
		case "+", "-", "!", "~":
			return runtimeSkipNumericExpression(expression.child(node.left))
		}
	case sourceBinary:
		return runtimeSkipNumericExpression(expression.child(node.left)) && runtimeSkipNumericExpression(expression.child(node.right))
	}
	return false
}

type FormattedCallVerifier struct {
	cfg    CFGCertificate
	source []string
	states []runtimeSkipState
}

func PrepareFormattedCallVerifier(cfg CFGCertificate) *FormattedCallVerifier {
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || !runtimeCFGSourceMatches(cfg) {
		return nil
	}
	states := runtimeSourceSkipStatesByIndex(view.function, cfg.NamePolicy, cfg.SyntaxPolicy)
	if states == nil {
		return nil
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	result := &FormattedCallVerifier{cfg: cfg, source: make([]string, count), states: make([]runtimeSkipState, count)}
	for i := range count {
		sourceIndex := i
		if count == len(view.executable) {
			sourceIndex = view.executable[i]
		}
		result.source[i] = cfg.Nodes[i].Source
		result.states[i] = states[sourceIndex]
	}
	return result
}

func (v *FormattedCallVerifier) Certifies(at int, target string) bool {
	_, ok := v.literalCall(at, target, false, nil)
	return ok
}

// TerminalCall evaluates source arguments using the caller facts checked by the terminal proof.
func (v *FormattedCallVerifier) TerminalCall(at int, target string, facts map[string]int) (string, bool) {
	return v.literalCall(at, target, true, facts)
}

func (v *FormattedCallVerifier) literalCall(at int, target string, arguments bool, facts map[string]int) (string, bool) {
	if v == nil || !v.cfg.Authority.Valid() || at < 0 || at >= len(v.source) || v.states[at] != runtimeSkipOff || v.cfg.Nodes[at].Source != v.source[at] {
		return "", false
	}
	cfg := v.cfg
	command, operands := sourceCommandWithPolicy(v.source[at], cfg.SyntaxPolicy)
	if !formattedOutput(command) || !outputCommandAvailable(command, cfg.Profile, 1) {
		return "", false
	}
	fragments, valid := syntax2.GuardedFormatFragments(operands)
	if !valid || len(fragments) == 0 {
		return "", false
	}
	var call string
	for _, fragment := range fragments {
		parts, ok := syntax2.SplitTopLevel(fragment.Source)
		if !ok || len(parts) == 0 || len(parts) > 3 {
			return "", false
		}
		if len(parts) == 3 {
			align := trimSyntaxSpace(parts[2], cfg.SyntaxPolicy)
			if !cfg.NamePolicy.Equal(NameVariables, align, "LEFT") && !cfg.NamePolicy.Equal(NameVariables, align, "RIGHT") {
				return "", false
			}
		}
		if len(parts) >= 2 {
			width, parsed := syntax2.Parse(syntax2.NewArena(), trimSyntaxSpace(parts[1], cfg.SyntaxPolicy), cfg.NamePolicy, cfg.SyntaxPolicy)
			size, known := syntax2.EvaluateConstant(width, nil, cfg.NamePolicy)
			if !parsed || known != syntax2.ConstantKnown || !size.Constant() || size.Min < 0 || int64(size.Min) > 2147483647 {
				return "", false
			}
		}
		expression, parsed := syntax2.Parse(syntax2.NewArena(), trimSyntaxSpace(parts[0], cfg.SyntaxPolicy), cfg.NamePolicy, cfg.SyntaxPolicy)
		if !parsed {
			return "", false
		}
		if fragment.String {
			if expression.Kind() == syntax2.String {
				continue
			}
			if expression.Kind() != syntax2.Call || expression.Node().Count != 1 || !cfg.NamePolicy.Equal(NameFunctions, expression.Symbol(), "TOSTR") {
				return "", false
			}
			shadow, known := cfg.Authority.Catalog().IssueFunctionShadowAuthority()
			if !known || !shadow.ValidFor(cfg.NamePolicy) || shadow.Shadows("TOSTR", cfg.NamePolicy) {
				return "", false
			}
			if _, ok := verifierContractForCall("TOSTR", VerifierMethodKind, cfg.Profile, 1); !ok {
				return "", false
			}
			expression = expression.Arg(0)
		}
		var visit func(syntax2.Ref) bool
		visit = func(current syntax2.Ref) bool {
			value, state := syntax2.EvaluateConstant(current, nil, cfg.NamePolicy)
			if state == syntax2.ConstantKnown {
				return value.Constant() && value.Kind == IntegerValue
			}
			node := current.Node()
			switch current.Kind() {
			case syntax2.Unary:
				return (current.Symbol() == "+" || current.Symbol() == "-") && visit(current.Child(node.Left))
			case syntax2.Binary:
				return (current.Symbol() == "+" || current.Symbol() == "-" || current.Symbol() == "*") && visit(current.Child(node.Left)) && visit(current.Child(node.Right))
			case syntax2.Call:
				if call != "" || !cfg.NamePolicy.Equal(NameFunctions, current.Symbol(), target) {
					return false
				}
				count := int(node.Count)
				if !arguments && count != 0 {
					return false
				}
				actuals := make([]string, count)
				for i := range count {
					value, state := syntax2.EvaluateConstant(current.Arg(i), facts, cfg.NamePolicy)
					if state != syntax2.ConstantKnown || !value.Constant() || value.Kind != IntegerValue {
						return false
					}
					actuals[i] = strconv.Itoa(value.Min)
				}
				_, builtin := verifierContractForCall(current.Symbol(), VerifierMethodKind, cfg.Profile, count)
				callee, _, ok := engine.CurrentCallee(cfg.Authority, target)
				if builtin || !ok || callee.ReturnDirective != "#FUNCTION" || count > len(callee.Parameters) || !arguments && count != len(callee.Parameters) {
					return false
				}
				for _, ref := range callee.RefParameters {
					if ref {
						return false
					}
				}
				call = current.Symbol() + "(" + strings.Join(actuals, ",") + ")"
				return true
			}
			return false
		}
		if !visit(expression) {
			return "", false
		}
	}
	valid = call != ""

	return call, valid
}

func CertifiesEvaluatedFormattedCall(cfg CFGCertificate, at int, target string) bool {
	return PrepareFormattedCallVerifier(cfg).Certifies(at, target)
}
