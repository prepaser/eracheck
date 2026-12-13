package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"slices"
	"strconv"
	"strings"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func summaryDirectRefReturn(function SummaryFunction) bool {
	if !slices.Contains(function.RefParameters, true) {
		return false
	}
	parser := summaryRefReturnParser{
		function:    function,
		expressions: newSummaryExpressionCache(),
		nodes:       function.CFG.Nodes,
	}
	returned, ok := parser.body(nil)
	return ok && returned.valid() && parser.atEnd()
}

type summaryRefReturnParser struct {
	function    SummaryFunction
	nodes       []graph.Node
	at          int
	depth       int
	expressions *summaryExpressionCache
}

const summaryRefReturnMaxDepth = 64

func (p *summaryRefReturnParser) atEnd() bool {
	p.skipMetadata()
	return p.at == len(p.nodes)
}

func (p *summaryRefReturnParser) skipMetadata() {
	for p.at < len(p.nodes) {
		source := strings.TrimSpace(p.nodes[p.at].Source)
		if source == "" || strings.HasPrefix(source, ";") {
			p.at++
			continue
		}
		command, _ := sourceCommand(source)
		switch command {
		case "#FUNCTION", "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE", "#ARGSIZE", "#ARGSSIZE":
			p.at++
		default:
			return
		}
	}
}

func (p *summaryRefReturnParser) body(stop map[string]bool) (summaryExprRef, bool) {
	var returned summaryExprRef
	p.skipMetadata()
	for p.at < len(p.nodes) {
		source := strings.TrimSpace(p.nodes[p.at].Source)
		command, operand := sourceCommand(source)
		if stop[command] {
			return returned, returned.valid()
		}
		switch command {
		case "RETURNF":
			if returned.valid() || !p.returnExpression(operand, &returned) {
				return summaryExprRef{}, false
			}
		case "IF":
			if returned.valid() {
				return summaryExprRef{}, false
			}
			var ok bool
			returned, ok = p.ifBlock(operand)
			if !ok {
				return summaryExprRef{}, false
			}
		default:
			return summaryExprRef{}, false
		}
		p.skipMetadata()
	}
	return returned, returned.valid()
}

func (p *summaryRefReturnParser) ifBlock(firstCondition string) (summaryExprRef, bool) {
	if p.depth >= summaryRefReturnMaxDepth {
		return summaryExprRef{}, false
	}
	p.depth++
	defer func() { p.depth-- }()
	branches := map[string]bool{"ELSEIF": true, "ELSE": true, "ENDIF": true}
	first, ok := p.branch(firstCondition, branches)
	if !ok {
		return summaryExprRef{}, false
	}
	returned := first
	hasElse := false
	for {
		p.skipMetadata()
		if p.at >= len(p.nodes) {
			return summaryExprRef{}, false
		}
		command, operand := sourceCommand(strings.TrimSpace(p.nodes[p.at].Source))
		switch command {
		case "ELSEIF":
			p.at++
			if !p.condition(operand) {
				return summaryExprRef{}, false
			}
			branch, ok := p.body(branches)
			if !ok || !sameSourceExpr(returned, branch) {
				return summaryExprRef{}, false
			}
		case "ELSE":
			if hasElse || strings.TrimSpace(operand) != "" {
				return summaryExprRef{}, false
			}
			hasElse = true
			p.at++
			branch, ok := p.body(map[string]bool{"ENDIF": true})
			if !ok || !sameSourceExpr(returned, branch) {
				return summaryExprRef{}, false
			}
		case "ENDIF":
			if !hasElse || strings.TrimSpace(operand) != "" {
				return summaryExprRef{}, false
			}
			p.at++
			return returned, true
		default:
			return summaryExprRef{}, false
		}
	}
}

func (p *summaryRefReturnParser) branch(condition string, stop map[string]bool) (summaryExprRef, bool) {
	if !p.condition(condition) {
		return summaryExprRef{}, false
	}
	p.at++
	return p.body(stop)
}

func (p *summaryRefReturnParser) returnExpression(source string, result *summaryExprRef) bool {
	expression, ok := p.expressions.parse(strings.TrimSpace(source))
	if !ok || summaryExpressionCallCount(expression) != 0 {
		return false
	}
	*result = expression
	p.at++
	return true
}

func (p *summaryRefReturnParser) condition(source string) bool {
	expression, ok := p.expressions.parse(strings.TrimSpace(source))
	return ok && summaryRefReturnCondition(expression, p.function)
}

func summaryRefReturnCondition(expression summaryExprRef, function SummaryFunction) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger:
		return true
	case sourceIdentifier, sourceArray:
		target := expression.symbol()
		if node.kind == sourceArray {
			if node.count != 1 || expression.arg(0).node().kind != sourceInteger || expression.arg(0).node().value < 0 {
				return false
			}
			target += ":" + strconv.Itoa(expression.arg(0).node().value)
		}
		parameters := summaryFunctionParameterTargets(function)
		index := summaryParameterIndex(parameters, target, function.NamePolicy)
		kinds := summaryParameterKinds(function)
		return index >= 0 && index < len(function.RefParameters) && !function.RefParameters[index] && index < len(kinds) && kinds[index] == value2.IntegerValue
	case sourceUnary:
		return summaryRefReturnCondition(expression.child(node.left), function)
	case sourceBinary:
		if expression.symbol() == "/" || expression.symbol() == "%" {
			return false
		}
		return summaryRefReturnCondition(expression.child(node.left), function) &&
			summaryRefReturnCondition(expression.child(node.right), function)
	case sourceConditional:
		return summaryRefReturnCondition(expression.child(node.left), function) &&
			summaryRefReturnCondition(expression.child(node.right), function) &&
			summaryRefReturnCondition(expression.child(node.third), function)
	default:
		return false
	}
}

func summaryExpressionCallCount(expression summaryExprRef) int {
	count := 0
	if expression.node().kind == sourceCall {
		count++
	}
	for _, child := range runtimeSelectorBindingChildren(expression) {
		count += summaryExpressionCallCount(child)
	}
	return count
}

func summaryReferenceDimensions(function SummaryFunction) [][]int {
	if !slices.Contains(function.RefParameters, true) {
		return nil
	}
	targets := summaryFunctionParameterTargets(function)
	out := make([][]int, len(targets))
	seen := make([]bool, len(targets))
	invalid := make([]bool, len(targets))
	for _, declaration := range function.Declarations {
		command, rest, known := summaryEffectiveDeclarationCommand(declaration, function.Profile, function.SyntaxPolicy)
		parts, complete := sourceSplitTopLevel(rest)
		if !complete || len(parts) == 0 {
			continue
		}
		fields := strings.Fields(parts[0])
		if len(fields) == 0 {
			continue
		}
		name, _, _ := strings.Cut(fields[len(fields)-1], ":")
		name, nameOK := function.NamePolicy.Normalize(policy2.NameVariables, name)
		if !nameOK {
			continue
		}
		matching := make([]int, 0, 1)
		for index, target := range targets {
			base, _, _ := strings.Cut(target, ":")
			base, targetOK := function.NamePolicy.Normalize(policy2.NameVariables, base)
			if targetOK && base == name && index < len(function.RefParameters) && function.RefParameters[index] {
				matching = append(matching, index)
			}
		}
		for _, index := range matching {
			if seen[index] {
				invalid[index] = true
				out[index] = nil
			}
			seen[index] = true
		}
		modifiers := make([]string, len(fields)-1)
		for index, field := range fields[:len(fields)-1] {
			modifiers[index] = key(field)
		}
		if !known || command != "#DIM" || len(fields) < 2 || !slices.Contains(modifiers, "REF") ||
			slices.Contains(modifiers, "CONST") || slices.Contains(modifiers, "CHARADATA") || slices.Contains(modifiers, "GLOBAL") {
			continue
		}
		dimensions := make([]int, len(parts)-1)
		if len(dimensions) == 0 {
			dimensions = []int{1}
		}
		valid := true
		for index, part := range parts[1:] {
			size, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || size < 0 {
				valid = false
				break
			}
			dimensions[index] = size
		}
		if !valid || len(dimensions) > 2 {
			continue
		}
		for _, index := range matching {
			if !invalid[index] {
				out[index] = append([]int(nil), dimensions...)
			}
		}
	}
	return out
}

func normalizeSummaryParameterMetadata(function SummaryFunction) SummaryFunction {
	if len(function.ParameterTargets) == 0 {
		function.ParameterTargets = summarySourceParameterTargets(function)
	} else {
		function.ParameterTargets = normalizeParameterTargetsWithPolicy(function.ParameterTargets, function.NamePolicy)
	}
	if len(function.ParameterDefaults) == 0 && len(function.ParameterOptional) == 0 {
		function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
	}
	return function
}

func normalizeParameterTarget(raw string) string {
	source, _, _ := strings.Cut(raw, "=")
	source = strings.TrimSpace(source)
	if target, fast := fastParameterTarget(source); fast {
		return target
	}
	return normalizeParameterTargetParsed(source)
}

func fastParameterTarget(source string) (string, bool) {
	if source == "" {
		return "", true
	}
	base, suffix, hasSuffix := strings.Cut(source, ":")
	if strings.Contains(suffix, ":") {
		return "", false
	}
	if base == "" || base[0] >= '0' && base[0] <= '9' {
		return "", false
	}
	for index := 0; index < len(base); index++ {
		character := base[index]
		if !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' || character == '@') {
			return "", false
		}
	}
	if hasSuffix {
		if suffix == "" {
			return "", true
		}
		for index := 0; index < len(suffix); index++ {
			if suffix[index] < '0' || suffix[index] > '9' {
				return "", false
			}
		}
		value, err := strconv.Atoi(suffix)
		if err != nil || value < 0 {
			return "", true
		}
		return key(base) + ":" + strconv.Itoa(value), true
	}
	return key(base) + ":0", true
}

func normalizeParameterTargetParsed(source string) string {
	target := ""
	withSourceExpression(source, func(expression summaryExprRef) bool {
		node := expression.node()
		switch node.kind {
		case sourceIdentifier:
			target = key(expression.symbol()) + ":0"
		case sourceArray:
			if node.count != 1 {
				return false
			}
			index := expression.arg(0).node()
			if index.kind != sourceInteger || index.value < 0 {
				return false
			}
			target = key(expression.symbol()) + ":" + strconv.Itoa(index.value)
		default:
			return false
		}
		return true
	})
	return target
}

func normalizeParameterTargets(targets []string) []string {
	return normalizeParameterTargetsWithPolicy(targets, defaultNamePolicy())
}

func normalizeParameterTargetWithOptionalPolicy(value string, policies ...policy2.NamePolicy) string {
	if len(policies) == 0 {
		return normalizeParameterTarget(value)
	}
	return normalizeParameterTargetWithPolicy(value, policies[0])
}

func normalizeParameterTargetsWithPolicy(targets []string, policy policy2.NamePolicy) []string {
	out := make([]string, len(targets))
	for i, target := range targets {
		out[i] = normalizeParameterTargetWithPolicy(target, policy)
	}
	return out
}

func summaryFunctionParameterTargets(function SummaryFunction) []string {
	if len(function.ParameterTargets) == len(function.Parameters) {
		return function.ParameterTargets
	}
	return function.Parameters
}

func summarySourceParameterTargets(function SummaryFunction) []string {
	if name, source, ok := summarySignatureHeader(strings.TrimSpace(function.Header)); ok {
		_ = name
		parts := pksyntax.SplitSourceTopLevel(source, ',')
		out := make([]string, len(parts))
		for i, raw := range parts {
			out[i] = normalizeParameterTargetWithPolicy(raw, function.NamePolicy)
		}
		return out
	}
	return normalizeParameterTargetsWithPolicy(function.Parameters, function.NamePolicy)
}

func summaryParameterKinds(function SummaryFunction) []value2.ValueKind {
	targets := function.ParameterTargets
	if len(targets) == 0 {
		targets = summarySourceParameterTargets(function)
	}
	kinds := make([]value2.ValueKind, len(targets))
	for i, target := range targets {
		base := target
		if colon := strings.IndexByte(base, ':'); colon >= 0 {
			base = base[:colon]
		}
		if contract, ok := summarySystemVariable(base); ok && contract.storage == systemVariableLocal && contract.writable {
			kinds[i] = value2.IntegerValue
			if contract.stringValue {
				kinds[i] = value2.StringValue
			}
		}
	}
	seen := make(map[string]bool)
	for _, declaration := range function.Declarations {
		command, rest, known := summaryEffectiveDeclarationCommand(declaration, function.Profile, function.SyntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		before, _, _ := strings.Cut(rest, ",")
		before, _, _ = strings.Cut(before, "=")
		fields := strings.Fields(before)
		if len(fields) == 0 {
			continue
		}
		decl, _, _ := strings.Cut(normalizeParameterTargetWithPolicy(fields[len(fields)-1], function.NamePolicy), ":")
		if decl == "" {
			continue
		}
		for i, target := range targets {
			base, _, _ := strings.Cut(target, ":")
			if base == decl {
				if seen[decl] || !known {
					kinds[i] = value2.UnknownValue
				} else if command == "#DIMS" {
					kinds[i] = value2.StringValue
				} else {
					kinds[i] = value2.IntegerValue
				}
			}
		}
		seen[decl] = true
	}
	return kinds
}

func summarySourceParameterContracts(function SummaryFunction) ([]string, []bool) {
	defaults, optional := summarySignatureParameterContractsFromHeader(function.Header, function.NamePolicy)
	for _, declaration := range function.Declarations {
		name := summaryDeclarationName(declaration, function.NamePolicy)
		parameters := function.Parameters
		if len(function.ParameterTargets) == len(parameters) {
			parameters = function.ParameterTargets
		}
		for index, parameter := range parameters {
			base, _, _ := strings.Cut(normalizeParameterTargetWithPolicy(parameter, function.NamePolicy), ":")
			if index < len(optional) && name != "" && base == name {
				optional[index] = true
			}
		}
	}
	for index, ref := range summarySignatureRefs(function) {
		if ref && index < len(optional) {
			optional[index] = false
		}
	}
	return defaults, optional
}

func summarySignatureParameterContractsFromHeader(header string, policies ...policy2.NamePolicy) ([]string, []bool) {
	if strings.TrimSpace(header) == "" {
		return nil, nil
	}
	_, source, ok := summarySignatureHeader(strings.TrimSpace(header))
	if !ok {
		return nil, nil
	}
	return summarySignatureParameterContracts(source, policies...)
}

func summarySignatureHeader(header string) (string, string, bool) {
	if header == "" || header[0] != '@' {
		return "", "", false
	}
	name := trimSyntaxSpace(header[1:], defaultSyntaxPolicy())
	if open := strings.IndexByte(name, '('); open >= 0 {
		close := strings.LastIndexByte(name, ')')
		if close < open || trimSyntaxSpace(name[close+1:], defaultSyntaxPolicy()) != "" {
			return "", "", false
		}
		return trimSyntaxSpace(name[:open], defaultSyntaxPolicy()), name[open+1 : close], true
	}
	if comma := strings.IndexByte(name, ','); comma >= 0 {
		return trimSyntaxSpace(name[:comma], defaultSyntaxPolicy()), name[comma+1:], true
	}
	return name, "", true
}

func summarySignatureParameters(source string, policies ...policy2.NamePolicy) []string {
	var parameters []string
	if strings.TrimSpace(source) == "" {
		return parameters
	}
	for _, raw := range pksyntax.SplitSourceTopLevel(source, ',') {
		parameters = append(parameters, summarySignatureParameter(raw, policies...))
	}
	return parameters
}

func summarySignatureParameter(raw string, policies ...policy2.NamePolicy) string {
	name, _, _ := strings.Cut(normalizeParameterTargetWithOptionalPolicy(raw, policies...), ":")
	return name
}

func summarySignatureTarget(raw string, policies ...policy2.NamePolicy) string {
	name := strings.TrimSpace(raw)
	if before, _, found := strings.Cut(name, "="); found {
		name = strings.TrimSpace(before)
	}
	return normalizeParameterTargetWithOptionalPolicy(name, policies...)
}

func summarySignatureTargets(source string, policies ...policy2.NamePolicy) []string {
	if strings.TrimSpace(source) == "" {
		return nil
	}
	parts := pksyntax.SplitSourceTopLevel(source, ',')
	result := make([]string, len(parts))
	for i, raw := range parts {
		result[i] = summarySignatureTarget(raw, policies...)
	}
	return result
}

func summarySignatureParameterContracts(source string, policies ...policy2.NamePolicy) ([]string, []bool) {
	if strings.TrimSpace(source) == "" {
		return nil, nil
	}
	parts := pksyntax.SplitSourceTopLevel(source, ',')
	defaults := make([]string, len(parts))
	optional := make([]bool, len(parts))
	for index, raw := range parts {
		name := strings.TrimSpace(raw)
		if before, after, found := strings.Cut(name, "="); found {
			optional[index] = true
			defaults[index] = strings.TrimSpace(after)
			name = before
		}
		parameter := summarySignatureParameter(name, policies...)
		policy := defaultNamePolicy()
		if len(policies) != 0 {
			policy = policies[0]
		}
		arg, _ := policy.Normalize(policy2.NameVariables, "ARG")
		args, _ := policy.Normalize(policy2.NameVariables, "ARGS")
		if parameter == arg || parameter == args {
			optional[index] = true
		}
	}
	return defaults, optional
}

func sameStringParameters(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if strings.TrimSpace(left[index]) != strings.TrimSpace(right[index]) {
			return false
		}
	}
	return true
}

func sameBoolParameters(left, right []bool) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func sameSignatureParameters(left, right []string, policies ...policy2.NamePolicy) bool {
	if len(left) != len(right) {
		return false
	}
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	for i := range left {
		rightName, ok := policy.Normalize(policy2.NameVariables, right[i])
		if !ok || left[i] != rightName {
			return false
		}
	}
	return true
}

func sameParameterTargets(left, right []string, policies ...policy2.NamePolicy) bool {
	if len(left) != len(right) {
		return false
	}
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	for i := range left {
		if normalizeParameterTargetWithOptionalPolicy(left[i], policy) != normalizeParameterTargetWithOptionalPolicy(right[i], policy) {
			return false
		}
	}
	return true
}

func validParameterTargets(targets []string, policies ...policy2.NamePolicy) bool {
	seen := make(map[string]bool, len(targets))
	for _, raw := range targets {
		target := normalizeParameterTargetWithOptionalPolicy(raw, policies...)
		if target == "" || seen[target] {
			return false
		}
		seen[target] = true
	}
	return true
}

func summaryScalarParameterTargets(header string) bool {
	if strings.TrimSpace(header) == "" {
		return true
	}
	_, source, ok := summarySignatureHeader(strings.TrimSpace(header))
	if !ok {
		return false
	}
	seen := map[string]bool{}
	for _, raw := range pksyntax.SplitSourceTopLevel(source, ',') {
		target, _, _ := strings.Cut(raw, "=")
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		name, suffix, indexed := strings.Cut(target, ":")
		name = key(strings.TrimSpace(name))
		if seen[name] || indexed && strings.TrimSpace(suffix) != "0" {
			return false
		}
		seen[name] = true
	}
	return true
}
