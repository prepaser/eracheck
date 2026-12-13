package engine

import (
	"strconv"
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func summaryGlobalFormal(function SummaryFunction, target string) bool {
	name, _, _ := strings.Cut(target, ":")
	name, ok := function.NamePolicy.Normalize(policy2.NameVariables, name)
	if !ok || name == "" {
		return false
	}
	if function.declarationIndexCurrent() {
		if function.declarationIndex.locals[name] {
			return false
		}
	} else {
		for _, declaration := range function.Declarations {
			if summaryDeclarationName(declaration, function.NamePolicy) == name {
				return false
			}
		}
	}
	if summaryAuthenticatedGlobalDeclarations(function)[name] {
		return true
	}
	variable, ok := summaryWritableSystemVariable(name)
	return ok && variable.storage != systemVariableLocal
}

func summaryFormalMutations(function SummaryFunction) []mutation.MutationTarget {
	var result []mutation.MutationTarget
	for index, target := range summaryFunctionParameterTargets(function) {
		if index < len(function.RefParameters) && function.RefParameters[index] || !summaryGlobalFormal(function, target) {
			continue
		}
		name, suffix, indexed := strings.Cut(normalizeParameterTargetWithPolicy(target, function.NamePolicy), ":")
		if !indexed {
			suffix = "0"
		}
		exact := true
		for _, part := range strings.Split(suffix, ":") {
			value, err := strconv.Atoi(part)
			if err != nil || value < 0 || strconv.Itoa(value) != part {
				exact = false
				break
			}
		}
		if exact {
			result = append(result, mutation.MutationTarget{Kind: mutation.MutationGlobalElement, Name: name, Suffix: ":" + suffix})
		} else {
			result = append(result, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: name})
		}
	}
	return result
}

func summaryPreservedFormalBindings(function SummaryFunction, state summaryState, program summaryProgram, verification SummaryVerification) []string {
	if !state.signature || verification.Fields&SummaryCallSafetyFields != SummaryCallSafetyFields || program.unsupported ||
		program.unknown != 0 || program.writes != 0 || len(program.bodyFootprint) != 0 || len(program.calls) != 0 || len(program.callSites) != 0 {
		return nil
	}
	bindings := make([]string, len(function.Parameters))
	for index, target := range summaryFunctionParameterTargets(function) {
		if index >= len(bindings) || index < len(function.RefParameters) && function.RefParameters[index] || !summaryGlobalFormal(function, target) {
			continue
		}
		name, suffix, indexed := strings.Cut(normalizeParameterTargetWithPolicy(target, function.NamePolicy), ":")
		if name == "" || indexed && suffix != "0" {
			continue
		}
		if !summaryNumericGlobalFormal(function, name) {
			continue
		}
		fact := runtimeFactArrayPrefix + name + ":0"
		if !summaryPreservationEffectOverlap(state.effects|state.unknown, fact) {
			bindings[index] = fact
		}
	}
	counts := make(map[string]int, len(bindings))
	for _, binding := range bindings {
		counts[binding]++
	}
	for i, binding := range bindings {
		if counts[binding] > 1 {
			bindings[i] = ""
		}
	}
	return bindings
}

func summaryNumericGlobalFormal(function SummaryFunction, name string) bool {
	if function.declarationIndexCurrent() && function.declarationIndex.globals[name] {
		return function.declarationIndex.numeric[name]
	}
	if summaryAuthenticatedGlobalDeclarations(function)[name] {
		for _, declaration := range summaryAuthenticatedGlobalSources(function) {
			if !summaryGlobalDeclarations([]proofsource.GlobalDeclaration{declaration}, function.NamePolicy)[name] {
				continue
			}
			return summaryNumericGlobalSource(declaration.Source)
		}
		return false
	}
	if system, ok := summaryWritableSystemVariable(name); ok {
		return system.storage == systemVariableGlobal && system.rank == 1 && !system.stringValue
	}
	return false
}

func (c *SummaryCapability) GlobalFormalBinding(index int) (string, bool) {
	if c == nil || !c.Valid() || c.fields&SummaryCallSafetyFields != SummaryCallSafetyFields || index < 0 || index >= len(c.state.globalBindings) {
		return "", false
	}
	target := c.state.globalBindings[index]
	return target, target != ""
}

var unknownMutableMutations = []mutation.MutationTarget{
	{Kind: mutation.MutationUnknownGlobals},
	{Kind: mutation.MutationUnknownRefs},
	{Kind: mutation.MutationUnknownElements},
}

func summaryDynamicNamedVariableSetter(name string) bool {
	return name == "SETVAR" || name == "VARSETEX" || name == "MAP_GETKEYS"
}

func unknownMutationsForWrites(writes uint8) []mutation.MutationTarget {
	var out []mutation.MutationTarget
	if writes&1 != 0 {
		out = append(out, mutation.MutationTarget{Kind: mutation.MutationUnknownGlobals})
	}
	if writes&2 != 0 {
		out = append(out, mutation.MutationTarget{Kind: mutation.MutationUnknownRefs})
	}
	if writes&4 != 0 {
		out = append(out, mutation.MutationTarget{Kind: mutation.MutationUnknownElements})
	}
	return out
}

type summaryMutationContext struct {
	function SummaryFunction
	policy   policy2.NamePolicy
	globals  map[string]bool
	locals   map[string]bool
	states   map[string]summaryState
}

func newSummaryMutationContext(
	function SummaryFunction,
	states map[string]summaryState,
) summaryMutationContext {
	parameters := summaryFunctionParameterTargets(function)
	locals := make(map[string]bool, len(parameters)+len(function.Declarations)+5)
	for _, name := range []string{"LOCAL", "LOCALS", "ARG", "ARGS"} {
		locals[name] = true
	}
	for _, parameter := range parameters {
		target := normalizeParameterTargetWithPolicy(parameter, function.NamePolicy)
		if summaryGlobalFormal(function, target) {
			continue
		}
		locals[target] = true
		if base, _, ok := strings.Cut(target, ":"); ok {
			locals[base] = true
		}
	}
	for _, declaration := range function.Declarations {
		if name := summaryDeclarationName(declaration, function.NamePolicy); name != "" {
			locals[name] = true
		}
	}
	return summaryMutationContext{
		function: function, policy: function.NamePolicy,
		globals: summaryGlobalDeclarationsForFunction(function),
		locals:  locals,
		states:  states,
	}
}

func summaryDeclarationName(source string, policies ...policy2.NamePolicy) string {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" && command != "#DIMS" {
		return ""
	}
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return ""
	}
	name := fields[len(fields)-1]
	if normalized, ok := policy.Normalize(policy2.NameVariables, name); ok {
		return normalized
	}
	if !policy.Configured {
		return key(name)
	}
	return ""
}

func (c summaryMutationContext) appendClassified(
	out []mutation.MutationTarget,
	expression summaryExprRef,
) []mutation.MutationTarget {
	if !expression.valid() {
		return append(out, unknownMutableMutations...)
	}
	node := expression.node()
	name, _ := c.policy.Normalize(policy2.NameVariables, expression.symbol())
	if name == "" && !c.policy.Configured {
		name = key(expression.symbol())
	}
	parameters := summaryFunctionParameterTargets(c.function)
	parameter := summaryParameterIndex(parameters, name, c.policy)
	baseRef := parameter >= 0 && parameter < len(c.function.RefParameters) && c.function.RefParameters[parameter]
	if node.kind == sourceArray && !baseRef {
		if suffix, exact := summaryExactSuffix(expression, parameters, c.states); exact {
			parameter = summaryParameterIndex(parameters, name+suffix, c.policy)
		}
	}
	ref := parameter >= 0 && parameter < len(c.function.RefParameters) &&
		c.function.RefParameters[parameter]
	switch node.kind {
	case sourceIdentifier:
		return c.appendIdentifierMutation(out, name, parameter, ref)
	case sourceArray:
		return c.appendArrayMutation(out, expression, name, parameter, ref)
	default:
		return append(out, unknownMutableMutations...)
	}
}

func (c summaryMutationContext) appendIdentifierMutation(
	out []mutation.MutationTarget,
	name string,
	parameter int,
	ref bool,
) []mutation.MutationTarget {
	system, systemOK := summaryWritableSystemVariable(name)
	switch {
	case ref:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationRefWhole, Parameter: parameter})
	case c.locals[name] || summaryEngineVariable(name):
		return out
	case c.globals[name]:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: name})
	case !systemOK:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationUnknownGlobals})
	case system.storage == systemVariableLocal || system.storage == systemVariableEngine:
		return out
	default:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: name})
	}
}

func (c summaryMutationContext) appendArrayMutation(
	out []mutation.MutationTarget,
	expression summaryExprRef,
	name string,
	parameter int,
	ref bool,
) []mutation.MutationTarget {
	suffix, exact := summaryExactSuffix(expression, summaryFunctionParameterTargets(c.function), c.states)
	system, systemOK := summaryWritableSystemVariable(name)
	systemOK = systemOK && system.rank > 0
	switch {
	case ref && exact:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationRefElement, Parameter: parameter, Suffix: suffix})
	case ref:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationRefWhole, Parameter: parameter})
	case c.locals[name]:
		return out
	case c.globals[name] && exact:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalElement, Name: name, Suffix: suffix})
	case c.globals[name]:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: name})
	case system.storage == systemVariableLocal || system.storage == systemVariableEngine:
		return out
	case systemOK && exact:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalElement, Name: name, Suffix: suffix})
	case systemOK:
		return append(out, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: name})
	default:
		return append(out,
			mutation.MutationTarget{Kind: mutation.MutationUnknownGlobals},
			mutation.MutationTarget{Kind: mutation.MutationUnknownElements},
		)
	}
}

func appendSummaryDirectMutationTargets(
	out []mutation.MutationTarget,
	source summarySourceOperation,
	context summaryMutationContext,
) []mutation.MutationTarget {
	if source.kind == summarySourceAssignmentOperation {
		out = context.appendScalarMutation(out, source.assignment.target.expression)
		out = appendSummaryExpressionMutations(out, source.assignment.value, context)
	}
	for _, operand := range source.operands {
		out = appendSummaryExpressionMutations(out, operand.expression, context)
	}
	for _, target := range source.mutations {
		if source.command == "FOR" || source.command == "INC" || source.command == "DEC" {
			out = context.appendScalarMutation(out, target.expression)
		} else {
			out = context.appendClassified(out, target.expression)
		}
	}
	if source.command == "ARRAYCOPY" && len(source.operands) > 1 {
		target := source.operands[1].expression
		if target.valid() && target.node().kind != sourceString {
			out = append(out, unknownMutableMutations...)
		}
	}
	return out
}

func appendSummaryExpressionMutations(out []mutation.MutationTarget, expression summaryExprRef, context summaryMutationContext) []mutation.MutationTarget {
	if !expression.valid() {
		return out
	}
	node := expression.node()
	switch node.kind {
	case sourceUnary:
		if expression.symbol() == "++" || expression.symbol() == "--" || expression.symbol() == "++post" || expression.symbol() == "--post" {
			out = context.appendScalarMutation(out, expression.child(node.left))
		}
		return appendSummaryExpressionMutations(out, expression.child(node.left), context)
	case sourceBinary:
		out = appendSummaryExpressionMutations(out, expression.child(node.left), context)
		if left, ok := evalCompactSourceConstant(expression.child(node.left)); ok && left.Constant() {
			if _, skip := pksyntax.ShortCircuit(expression.symbol(), left); skip {
				return out
			}
		}
		out = appendSummaryExpressionMutations(out, expression.child(node.right), context)
	case sourceConditional:
		condition := expression.child(node.left)
		out = appendSummaryExpressionMutations(out, condition, context)
		if value, ok := evalCompactSourceConstant(condition); ok && value.Constant() {
			if value.Min != 0 {
				return appendSummaryExpressionMutations(out, expression.child(node.right), context)
			}
			return appendSummaryExpressionMutations(out, expression.child(node.third), context)
		}
		out = appendSummaryExpressionMutations(out, expression.child(node.right), context)
		out = appendSummaryExpressionMutations(out, expression.child(node.third), context)
	case sourceCall, sourceArray:
		for i := range int(node.count) {
			out = appendSummaryExpressionMutations(out, expression.arg(i), context)
		}
	}
	return out
}

func (c summaryMutationContext) appendScalarMutation(out []mutation.MutationTarget, target summaryExprRef) []mutation.MutationTarget {
	start := len(out)
	out = c.appendClassified(out, target)
	if !target.valid() || target.node().kind != sourceIdentifier {
		return out
	}
	name, known := c.policy.Normalize(policy2.NameVariables, target.symbol())
	variable, system := summarySystemVariableForKey(name)
	if known && system && variable.storage == systemVariableGlobal && variable.rank == 1 {
		for index := start; index < len(out); index++ {
			if out[index].Kind == mutation.MutationGlobalWhole && out[index].Name == name {
				out[index].Kind, out[index].Suffix = mutation.MutationGlobalElement, ":0"
			}
		}
	}
	return out
}

func appendSubstitutedMutationTargets(
	out []mutation.MutationTarget,
	callee []mutation.MutationTarget,
	actuals []summaryExprRef,
	context summaryMutationContext,
) []mutation.MutationTarget {
	for _, target := range callee {
		switch target.Kind {
		case mutation.MutationGlobalWhole, mutation.MutationGlobalElement,
			mutation.MutationUnknownGlobals, mutation.MutationUnknownRefs, mutation.MutationUnknownElements:
			out = append(out, target)
		case mutation.MutationRefWhole, mutation.MutationRefElement:
			if target.Parameter < 0 || target.Parameter >= len(actuals) {
				out = append(out, unknownMutableMutations...)
				continue
			}
			start := len(out)
			out = context.appendClassified(out, actuals[target.Parameter])
			if target.Kind == mutation.MutationRefElement {
				appendMutationSuffix(out[start:], target.Suffix)
			}
		}
	}
	return out
}

func appendMutationSuffix(targets []mutation.MutationTarget, suffix string) []mutation.MutationTarget {
	for i := range targets {
		switch targets[i].Kind {
		case mutation.MutationGlobalWhole:
			targets[i].Kind, targets[i].Suffix = mutation.MutationGlobalElement, suffix
		case mutation.MutationGlobalElement:
			targets[i].Kind, targets[i].Suffix = mutation.MutationGlobalWhole, ""
		case mutation.MutationRefWhole:
			targets[i].Kind, targets[i].Suffix = mutation.MutationRefElement, suffix
		case mutation.MutationRefElement:
			targets[i].Kind, targets[i].Suffix = mutation.MutationRefWhole, ""
		}
	}
	return targets
}
