package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type BuiltinOutputEffect uint8

const (
	BuiltinOutputUnknown BuiltinOutputEffect = iota
	BuiltinOutputNoWrite
	BuiltinOutputResultZero
)

// AuthenticatedBuiltinOutput classifies a direct builtin call in current source.
func AuthenticatedBuiltinOutput(authority *CFGAuthority, owner string, statement uint64, source, name string) BuiltinOutputEffect {
	if statement == 0 || authority == nil || !authority.Valid() || authority.Profile() != EngineEmueraEM {
		return BuiltinOutputUnknown
	}
	view, ok := builtinOutputFunction(authority, owner)
	if !ok {
		return BuiltinOutputUnknown
	}
	index, found := view.statements[statement]
	if !found || index < 0 || !view.unambiguous[index] || trimSyntaxSpace(view.function.CFG.Nodes[index].Source, authority.SyntaxPolicy()) != trimSyntaxSpace(source, authority.SyntaxPolicy()) {
		return BuiltinOutputUnknown
	}
	effect := view.effect(index, name)
	if !authority.Valid() {
		return BuiltinOutputUnknown
	}
	return effect
}

// AuthenticatedBuiltinOutputNode binds the supplied graph position to the current source function.
func AuthenticatedBuiltinOutputNode(c CFGCertificate, owner string, at int, name string) BuiltinOutputEffect {
	if c.Authority == nil || !c.Authority.Valid() || c.Profile != EngineEmueraEM || c.Profile != c.Authority.Profile() ||
		c.NamePolicy.Revision() != c.Authority.PolicyRevision() || !c.Authority.SyntaxMatches(c.SyntaxPolicy) || at < 0 || at >= len(c.Nodes) {
		return BuiltinOutputUnknown
	}
	view, ok := builtinOutputFunction(c.Authority, owner)
	if !ok || view.function.CFG.FunctionIdentity != c.FunctionIdentity {
		return BuiltinOutputUnknown
	}
	count := len(c.Nodes)
	for count > 0 && trimSyntaxSpace(c.Nodes[count-1].Source, c.SyntaxPolicy) == "" {
		count--
	}
	if count != len(view.executable) || at >= count {
		return BuiltinOutputUnknown
	}
	for i, index := range view.executable {
		if trimSyntaxSpace(view.function.CFG.Nodes[index].Source, c.SyntaxPolicy) != trimSyntaxSpace(c.Nodes[i].Source, c.SyntaxPolicy) {
			return BuiltinOutputUnknown
		}
	}
	index := view.executable[at]
	if !view.unambiguous[index] {
		return BuiltinOutputUnknown
	}
	effect := view.effect(index, name)
	if !c.Authority.Valid() {
		return BuiltinOutputUnknown
	}
	return effect
}

func authenticatedBuiltinOutputNode(function engine.SummaryFunction, at int, name string, tables *tablePrefixIndex, enums *enumFunctionIndex) BuiltinOutputEffect {
	c := function.CFG
	if at < 0 || at >= len(c.Nodes) {
		return BuiltinOutputUnknown
	}
	if (name == "DT_TOXML" || name == "XML_GET_BYNAME") && resourceReleasedImmediately(function, at, name, tables) {
		return BuiltinOutputNoWrite
	}
	if name == "REGEXPMATCH" && regexWithoutOutput(c.Nodes[at].Source, function) {
		return BuiltinOutputNoWrite
	}
	if name == "DT_SELECT" {
		if table, ok := emptyTableSelectOutput(c.Nodes[at].Source, function); ok && tables.fresh(at, table) {
			return BuiltinOutputNoWrite
		}
	}
	method, argument, ok := literalBuiltinStatement(c.Nodes[at].Source, function)
	if !ok || method != name {
		return BuiltinOutputUnknown
	}
	switch method {
	case "ENUMFUNCBEGINSWITH":
		catalog := c.Authority.Catalog()
		if catalog == nil || !catalog.HasPrivateSnapshot() {
			return BuiltinOutputUnknown
		}
		if enums.excludes(catalog, argument) {
			return BuiltinOutputNoWrite
		}
	case "DT_SELECT":
		if tables.fresh(at, argument) {
			return BuiltinOutputResultZero
		}
	}
	return BuiltinOutputUnknown
}

func regexWithoutOutput(source string, function engine.SummaryFunction) bool {
	c := function.CFG
	left, rhs, op, assigned := summarySourceAssignmentParts(source)
	if assigned {
		if op != "=" || !numericOutputAssignment(function, left) {
			return false
		}
		source = rhs
	}
	return withSourceExpressionNamePolicy(source, c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool {
		if e.node().kind != sourceCall || (e.node().count != 2 && e.node().count != 3) || e.arg(0).node().kind != sourceString || e.arg(1).node().kind != sourceString {
			return false
		}
		name, known := verifierBuiltinName(e.symbol(), c.NamePolicy, c.Authority)
		if !known || name != "REGEXPMATCH" {
			return false
		}
		if e.node().count == 2 {
			return true
		}
		flag, known := evalCompactSourceConstant(e.arg(2))
		return known && flag.Constant() && flag.Min == 0
	})
}

func emptyTableSelectOutput(text string, function engine.SummaryFunction) (string, bool) {
	c := function.CFG
	left, rhs, op, assigned := summarySourceAssignmentParts(text)
	if assigned {
		if op != "=" || !numericOutputAssignment(function, left) {
			return "", false
		}
		text = rhs
	}
	text = strings.TrimSpace(text)
	open := strings.IndexByte(text, '(')
	if open < 0 || !strings.HasSuffix(text, ")") {
		return "", false
	}
	method, known := verifierBuiltinName(strings.TrimSpace(text[:open]), c.NamePolicy, c.Authority)
	if !known || method != "DT_SELECT" {
		return "", false
	}
	parts, ok := syntax.SplitTopLevel(text[open+1 : len(text)-1])
	if !ok || len(parts) != 4 {
		return "", false
	}
	var key string
	if !withSourceExpressionNamePolicy(parts[0], c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool {
		if e.node().kind != sourceString {
			return false
		}
		key = e.symbol()
		return true
	}) {
		return "", false
	}
	for _, part := range parts[1:3] {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if !withSourceExpressionNamePolicy(part, c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool { return e.node().kind == sourceString }) {
			return "", false
		}
	}
	if !withSourceExpressionNamePolicy(parts[3], c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool { return e.node().kind == sourceIdentifier }) {
		return "", false
	}
	return key, true
}

func asciiText(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func literalBuiltinStatement(source string, function engine.SummaryFunction) (string, string, bool) {
	c := function.CFG
	source = strings.TrimSpace(source)
	left, rhs, op, assigned := summarySourceAssignmentParts(source)
	if assigned {
		if op != "=" || !numericOutputAssignment(function, left) {
			return "", "", false
		}
		source = rhs
	}
	var name, arg string
	ok := withSourceExpressionNamePolicy(source, c.NamePolicy, c.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceCall || expression.node().count != 1 || expression.arg(0).node().kind != sourceString {
			return false
		}
		var known bool
		name, known = verifierBuiltinName(expression.symbol(), c.NamePolicy, c.Authority)
		if !known {
			return false
		}
		arg = expression.arg(0).symbol()
		return true
	})
	if !ok && !assigned {
		command, operand := sourceCommandWithPolicy(source, c.SyntaxPolicy)
		var known bool
		name, known = verifierBuiltinName(command, c.NamePolicy, c.Authority)
		if !known {
			return "", "", false
		}
		ok = withSourceExpressionNamePolicy(operand, c.NamePolicy, c.SyntaxPolicy, func(expression summaryExprRef) bool {
			if expression.node().kind != sourceString {
				return false
			}
			arg = expression.symbol()
			return true
		})
	}
	return name, arg, ok
}

func numericOutputAssignment(function engine.SummaryFunction, left string) bool {
	c := function.CFG
	target, ok := runtimeMutationCanonicalTargetWithPolicyAndSyntax(left, c.NamePolicy, c.SyntaxPolicy)
	if !ok {
		return false
	}
	name, _, _ := strings.Cut(target, ":")
	catalog := c.Authority.Catalog()
	if catalog == nil {
		return false
	}
	locals := catalog.SourceDeclarations(source.DeclarationArray, function.Name, name)
	globals := catalog.SourceDeclarations(source.DeclarationGlobal, "", name)
	if len(locals)+len(globals) == 0 {
		contract, ok := runtimeMutationSystemContractWithPolicy(name, c.NamePolicy)
		return ok && !contract.stringValue
	}
	if len(locals)+len(globals) != 1 {
		return false
	}
	declaration := append(locals, globals...)[0]
	if declaration.Ambiguous {
		return false
	}
	info, declared, ok := runtimeMutationParseDeclaration(declaration.Source)
	if !ok || info.stringValue || info.constant || !c.NamePolicy.Equal(NameVariables, name, declared) {
		return false
	}
	command, operands := sourceCommandWithPolicy(declaration.Source, c.SyntaxPolicy)
	if command != "#DIM" {
		return false
	}
	parts := summarySourceOperandParts(operands)
	if len(parts) == 0 {
		return false
	}
	for field := range strings.FieldsSeq(parts[0]) {
		if strings.EqualFold(field, "REF") {
			return false
		}
	}
	return true
}

func resourceReleasedImmediately(function engine.SummaryFunction, at int, method string, tables *tablePrefixIndex) bool {
	c := function.CFG
	if at <= 0 || at >= len(c.Nodes) {
		return false
	}
	text := c.Nodes[at].Source
	command, operands := sourceCommandWithPolicy(text, c.SyntaxPolicy)
	name, known := verifierBuiltinName(command, c.NamePolicy, c.Authority)
	if !known || name != method {
		var ok bool
		operands, ok = runtimeDirectOutputCallOperands(text, method, c.NamePolicy, c.SyntaxPolicy)
		if !ok {
			operands, ok = runtimeSingleFormattedOutputOperands(text, method, c.NamePolicy, c.SyntaxPolicy)
		}
		if !ok {
			return false
		}
		name, known = verifierBuiltinName(method, c.NamePolicy, c.Authority)
		if !known || name != method {
			return false
		}
	}
	args, ok := runtimeMutationArguments(operands)
	if !ok || len(args) < 1 || len(args) > 4 {
		return false
	}
	var table string
	if !withSourceExpressionNamePolicy(args[0], c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool {
		if e.node().kind != sourceString {
			return false
		}
		table = e.symbol()
		return true
	}) {
		return false
	}
	for _, arg := range args[1:] {
		if !withSourceExpressionNamePolicy(arg, c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool { return summaryExpressionCallCount(e) == 0 }) {
			return false
		}
	}
	released, key, ok := literalBuiltinStatement(c.Nodes[at-1].Source, function)
	release := "DT_RELEASE"
	if method == "XML_GET_BYNAME" {
		release = "XML_RELEASE"
	}
	if !ok || released != release || key != table {
		return false
	}
	return tables.immediatelyPreceded(at)
}

func runtimeSingleFormattedOutputOperands(text, method string, names NamePolicy, tokens SyntaxPolicy) (string, bool) {
	command, body := sourceCommandWithPolicy(text, tokens)
	if !formattedOutput(command) {
		return "", false
	}
	body = strings.TrimSpace(body)
	delimiter := byte('%')
	if method == "XML_GET_BYNAME" {
		delimiter = '{'
	}
	end := byte('%')
	if delimiter == '{' {
		end = '}'
	}
	if len(body) < 3 || body[0] != delimiter || body[len(body)-1] != end {
		return "", false
	}
	inner := strings.TrimSpace(body[1 : len(body)-1])
	parts, ok := runtimeMutationArguments(inner)
	if !ok || len(parts) == 0 || len(parts) > 3 {
		return "", false
	}
	inner = parts[0]
	if !withSourceExpressionNamePolicy(inner, names, tokens, func(e summaryExprRef) bool {
		return e.node().kind == sourceCall && names.Equal(NameFunctions, e.symbol(), method) && summaryExpressionCallCount(e) == 1
	}) {
		return "", false
	}
	return runtimeDirectOutputCallOperands("TEMP="+inner, method, names, tokens)
}
