package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"maps"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strings"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func invalidateSummaryAssignmentAliases(target summaryExprRef, context summaryPostContext, out *summaryPostValues) {
	ref, suffix, global, classified := classifySummaryDetailedTarget(target, context.function, context.globals, context.states)
	var written value2.Value
	if classified {
		if ref >= 0 {
			written = out.detailed.refElements[ref][suffix]
		} else {
			written = out.detailed.globals[global]
		}
	} else if target.valid() && target.node().kind == sourceIdentifier {
		ref = summaryParameterIndex(summaryFunctionParameterTargets(context.function), target.symbol(), context.function.NamePolicy)
		written = out.refs[ref]
	}
	for index, value := range out.refs {
		if !written.Tracked() || value != written {
			delete(out.refs, index)
		}
	}
	for index, elements := range out.detailed.refElements {
		for suffix, value := range elements {
			if !written.Tracked() || value != written {
				delete(elements, suffix)
			}
		}
		if len(elements) == 0 {
			delete(out.detailed.refElements, index)
		}
	}
	for name, value := range out.detailed.globals {
		if global != "" && summaryGlobalBase(name) != summaryGlobalBase(global) {
			continue
		}
		if !written.Tracked() || value != written {
			delete(out.detailed.globals, name)
		}
	}
}

func clearSummaryAliasedValues(values *summaryPostValues) {
	clear(values.refs)
	clear(values.detailed.globals)
	clear(values.detailed.refElements)
}

func invalidateSummaryAliasedMutations(values *summaryPostValues, mutations []mutation2.MutationTarget) {
	for _, mutation := range mutations {
		switch mutation.Kind {
		case mutation2.MutationGlobalWhole:
			for name := range values.detailed.globals {
				if summaryGlobalBase(name) == mutation.Name {
					delete(values.detailed.globals, name)
				}
			}
			clear(values.refs)
			clear(values.detailed.refElements)
		case mutation2.MutationGlobalElement:
			for name := range values.detailed.globals {
				if summaryGlobalElementMatches(name, mutation) {
					delete(values.detailed.globals, name)
				}
			}
			clear(values.refs)
			clear(values.detailed.refElements)
		case mutation2.MutationRefWhole:
			clearSummaryAliasedValues(values)
		case mutation2.MutationRefElement:
			clearSummaryAliasedValues(values)
		default:
			clearSummaryAliasedValues(values)
		}
	}
}

func summaryGlobalElementMatches(name string, mutation mutation2.MutationTarget) bool {
	if after, ok := strings.CutPrefix(name, summaryArrayPrefix); ok {
		base, suffix, ok := strings.Cut(after, ":")
		return ok && base == mutation.Name && ":"+suffix == mutation.Suffix
	}
	return mutation.Suffix == ":0" && name == mutation.Name
}

func summaryCallMutationTargets(at int, context summaryPostContext) ([]mutation2.MutationTarget, bool) {
	var targets []mutation2.MutationTarget
	for _, site := range context.program.callSites[at] {
		callee, ok := context.states[site.target]
		if !ok || callee.writes != 0 {
			return nil, false
		}
		targets = appendSubstitutedMutationTargets(
			targets, callee.mutations, context.program.callSiteActuals(site), context.program.mutation,
		)
	}
	if len(targets) == 0 {
		for _, call := range context.program.calls[at] {
			callee, ok := context.states[call.Target]
			if !ok || callee.writes != 0 {
				return nil, false
			}
			targets = appendSubstitutedMutationTargets(targets, callee.mutations, nil, context.program.mutation)
		}
	}
	return mutation2.CanonicalMutationTargetsInPlaceWithPolicy(targets, context.function.NamePolicy), true
}

func summaryAliasedStorageWrite(at int, op summaryOperation, context summaryPostContext) (direct, uncertain, callOnly bool) {
	if op.unknownCall {
		return false, true, false
	}
	other := false
	if op.assignment.valid && summaryAliasStorageTarget(op.assignment.target, context) {
		direct = true
		other = true
	}
	if summaryKnownDirectSummaryCall(at, op, context) {
		return direct, false, false
	}
	if op.writes != 0 {
		return direct, true, false
	}
	operands := context.program.operationOperands(op)
	if (key(op.command) == "INC" || key(op.command) == "DEC") && len(operands) > 0 &&
		summaryAliasStorageTarget(operands[0], context) {
		return direct, true, false
	}
	if contract, ok := verifierCommandMetadata(op.command); ok {
		for _, index := range contract.MutationTargets {
			if index >= 0 && index < len(operands) && summaryAliasStorageTarget(operands[index], context) {
				uncertain = true
				other = true
			}
		}
	}
	for _, operand := range operands {
		if summaryExpressionMutatesAliasableStorage(operand, context) {
			uncertain = true
			other = true
		}
	}
	if op.assignment.valid && summaryExpressionMutatesAliasableStorage(op.assignment.value, context) {
		uncertain = true
		other = true
	}
	callWrite := len(context.program.calls[at]) != 0 && summaryCallWritesAliasableStorage(at, context)
	if callWrite {
		uncertain = true
		callOnly = !other
		for _, call := range context.program.calls[at] {
			if call.Optional {
				callOnly = false
				break
			}
		}
	}
	return direct, uncertain, callOnly
}

func summaryKnownDirectSummaryCall(at int, op summaryOperation, context summaryPostContext) bool {
	command := key(op.command)
	if summaryFormCallCommand(command) {
		if !summaryKnownMandatoryFormCall(op, context.function, context.states) {
			return false
		}
	} else if !summaryMandatoryDirectCall(command) {
		return false
	}
	calls := context.program.calls[at]
	if len(calls) != 1 || calls[0].Optional || !context.function.NamePolicy.Equal(policy2.NameFunctions, calls[0].Target, op.target) {
		return false
	}
	_, ok := context.states[keyWithPolicy(calls[0].Target, context.function.NamePolicy, policy2.NameFunctions)]
	return ok
}

func summaryMandatoryDirectCall(command string) bool {
	execution := contracts.ExecutionFor(command)
	return (execution.Operation == contracts.OpCall || execution.Operation == contracts.OpJump) && !execution.OptionalCall
}

func summaryKnownMandatoryFormCall(op summaryOperation, function SummaryFunction, states map[string]summaryState) bool {
	execution := contracts.ExecutionFor(key(op.command))
	if execution.OptionalCall || execution.Operation != contracts.OpFormCall && execution.Operation != contracts.OpFormJump {
		return false
	}
	command, rest := sourceCommand(op.source)
	if command != key(op.command) {
		return false
	}
	rawTarget := sourceFormName(rest)
	resolver := function.CFG.Authority.FormResolver(function.CFG.FunctionIdentity, function.NamePolicy, function.SyntaxPolicy, function.Profile)
	binding := resolver.Resolve(rest)
	if !binding.Exact() || rawTarget == "" || !strings.HasPrefix(rest, rawTarget) {
		return false
	}
	if _, ok := CallSiteActualParts(rest[len(rawTarget):], function.SyntaxPolicy); !ok {
		return false
	}
	target, known := function.NamePolicy.NormalizeLiteral(policy2.NameFunctions, binding.Target)
	if !known || target != op.target {
		return false
	}
	_, ok := states[target]
	return ok
}

func summaryAliasStorageTarget(expression summaryExprRef, context summaryPostContext) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind != sourceIdentifier && node.kind != sourceArray {
		return false
	}
	name, _ := context.function.NamePolicy.Normalize(policy2.NameVariables, expression.symbol())
	if name == "" && !context.function.NamePolicy.Configured {
		name = key(expression.symbol())
	}
	if context.globals[name] || summaryRefParameter(context.function, name) {
		return true
	}
	if node.kind == sourceArray {
		if index := summaryParameterIndex(summaryFunctionParameterTargets(context.function), name, context.function.NamePolicy); index >= 0 &&
			index < len(context.function.RefParameters) && context.function.RefParameters[index] {
			return true
		}
	}
	return false
}

func summaryRefParameter(function SummaryFunction, name string) bool {
	parameters := summaryFunctionParameterTargets(function)
	for index, parameter := range parameters {
		if index < len(function.RefParameters) && function.RefParameters[index] && function.NamePolicy.Equal(policy2.NameVariables, parameter, name) {
			return true
		}
	}
	return false
}

func summaryExpressionMutatesAliasableStorage(expression summaryExprRef, context summaryPostContext) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall {
		if contract, ok := verifierMethodMetadata(expression.symbol()); ok {
			for _, index := range contract.MutationTargets {
				if index >= 0 && index < int(node.count) && summaryAliasStorageTarget(expression.arg(index), context) {
					return true
				}
			}
		}
		_, possible := summaryCallArgumentLimits(expression, node, context.states, context.function.Profile)
		for index := range possible {
			if summaryExpressionMutatesAliasableStorage(expression.arg(index), context) {
				return true
			}
		}
		return false
	}
	switch node.kind {
	case sourceUnary:
		return summaryExpressionMutatesAliasableStorage(expression.child(node.left), context)
	case sourceBinary:
		return summaryExpressionMutatesAliasableStorage(expression.child(node.left), context) ||
			summaryExpressionMutatesAliasableStorage(expression.child(node.right), context)
	case sourceConditional:
		return summaryExpressionMutatesAliasableStorage(expression.child(node.left), context) ||
			summaryExpressionMutatesAliasableStorage(expression.child(node.right), context) ||
			summaryExpressionMutatesAliasableStorage(expression.child(node.third), context)
	case sourceArray:
		for index := range int(node.count) {
			if summaryExpressionMutatesAliasableStorage(expression.arg(index), context) {
				return true
			}
		}
	}
	return false
}

func summaryCallWritesAliasableStorage(at int, context summaryPostContext) bool {
	for _, call := range context.program.calls[at] {
		calleeName, nameOK := context.function.NamePolicy.Normalize(policy2.NameFunctions, call.Target)
		if !nameOK {
			return true
		}
		callee, ok := context.states[calleeName]
		if !ok || callee.writes != 0 {
			return true
		}
		for _, mutation := range callee.mutations {
			switch mutation.Kind {
			case mutation2.MutationGlobalWhole, mutation2.MutationGlobalElement, mutation2.MutationRefWhole, mutation2.MutationRefElement,
				mutation2.MutationUnknownGlobals, mutation2.MutationUnknownRefs, mutation2.MutationUnknownElements:
				return true
			}
		}
	}
	return false
}

func transferSummaryLocalValues(at int, op summaryOperation, context summaryPostContext, value *summaryPostValues) {
	if len(context.locals) == 0 {
		return
	}
	var target string
	if op.assignment.valid && op.assignment.target.valid() && op.assignment.target.node().kind == sourceIdentifier {
		name, ok := context.function.NamePolicy.Normalize(policy2.NameVariables, op.assignment.target.symbol())
		if !ok {
			name = ""
		}
		if context.locals[name] {
			target = name
		}
	}
	var next value2.Value
	known := false
	if target != "" && (op.assignment.operator == "=" || op.assignment.operator == "'=") && !op.assignment.rawString {
		environment := summaryReturnEnvironment(context.function, *value, true)
		result := evalSummaryResultIn(
			op.assignment.value, summaryFunctionParameterTargets(context.function), nil,
			context.function.RefParameters, context.states, environment, context.function.Profile,
		)
		if result.State == pksyntax.ConstantKnown && result.Value.Tracked() {
			next, known = result.Value, true
		}
	}
	if summaryLocalStateInvalidated(at, op, context) {
		clear(value.locals)
	}
	if target != "" {
		if value.locals == nil {
			value.locals = map[string]value2.Value{}
		}
		if known {
			value.locals[target] = next
		} else {
			delete(value.locals, target)
		}
	}
}

func summaryLocalStateInvalidated(at int, op summaryOperation, context summaryPostContext) bool {
	if op.unknownCall || op.writes != 0 || len(context.program.operationMutations(op)) != 0 ||
		len(context.program.calls[at]) != 0 {
		return true
	}
	if op.assignment.valid && op.assignment.target.valid() && op.assignment.target.node().kind == sourceArray {
		name, ok := context.function.NamePolicy.Normalize(policy2.NameVariables, op.assignment.target.symbol())
		if ok && context.locals[name] {
			return true
		}
	}
	operands := context.program.operationOperands(op)
	if key(op.command) == "INC" || key(op.command) == "DEC" {
		if len(operands) > 0 && summaryMutationTargetIsLocal(operands[0], context.locals, context.function.NamePolicy) {
			return true
		}
	}
	if contract, ok := verifierCommandMetadata(op.command); ok {
		for _, index := range contract.MutationTargets {
			if index >= 0 && index < len(operands) && summaryMutationTargetIsLocal(operands[index], context.locals, context.function.NamePolicy) {
				return true
			}
		}
	}
	if op.assignment.valid {
		return summaryExpressionMutatesLocal(op.assignment.value, context.locals, context.function.NamePolicy)
	}
	for _, operand := range operands {
		if summaryExpressionMutatesLocal(operand, context.locals, context.function.NamePolicy) {
			return true
		}
	}
	return false
}

func summaryMutationTargetIsLocal(expression summaryExprRef, locals map[string]bool, policy policy2.NamePolicy) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	name, ok := policy.Normalize(policy2.NameVariables, expression.symbol())
	return ok && (node.kind == sourceIdentifier || node.kind == sourceArray) && locals[name]
}

func summaryExpressionMutatesLocal(expression summaryExprRef, locals map[string]bool, policy policy2.NamePolicy) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall {
		if contract, ok := verifierMethodMetadata(expression.symbol()); ok {
			for _, index := range contract.MutationTargets {
				if index >= 0 && index < int(node.count) && summaryMutationTargetIsLocal(expression.arg(index), locals, policy) {
					return true
				}
			}
		}
		for index := range int(node.count) {
			if summaryExpressionMutatesLocal(expression.arg(index), locals, policy) {
				return true
			}
		}
		return false
	}
	switch node.kind {
	case sourceUnary:
		return summaryExpressionMutatesLocal(expression.child(node.left), locals, policy)
	case sourceBinary:
		return summaryExpressionMutatesLocal(expression.child(node.left), locals, policy) ||
			summaryExpressionMutatesLocal(expression.child(node.right), locals, policy)
	case sourceConditional:
		return summaryExpressionMutatesLocal(expression.child(node.left), locals, policy) ||
			summaryExpressionMutatesLocal(expression.child(node.right), locals, policy) ||
			summaryExpressionMutatesLocal(expression.child(node.third), locals, policy)
	case sourceArray:
		for index := range int(node.count) {
			if summaryExpressionMutatesLocal(expression.arg(index), locals, policy) {
				return true
			}
		}
	}
	return false
}

func summaryReturnEnvironment(function SummaryFunction, values summaryPostValues, includePostState ...bool) map[string]value2.Value {
	includePost := len(includePostState) != 0 && includePostState[0]
	var environment map[string]value2.Value
	set := func(name string, value value2.Value, overwrite bool) {
		if name == "" || !value.Tracked() {
			return
		}
		if environment == nil {
			environment = make(map[string]value2.Value, len(values.locals)+len(values.refs)+len(values.detailed.globals))
		}
		if after, ok := strings.CutPrefix(name, summaryArrayPrefix); ok {
			base, suffix, ok := strings.Cut(after, ":")
			if !ok {
				return
			}
			base, ok = function.NamePolicy.Normalize(policy2.NameVariables, base)
			if !ok {
				return
			}
			name = summaryArrayPrefix + base + ":" + suffix
		} else {
			var ok bool
			name, ok = function.NamePolicy.Normalize(policy2.NameVariables, name)
			if !ok {
				return
			}
		}
		if overwrite || environment[name].Kind == value2.UnknownValue {
			environment[name] = value
		}
	}
	for name, value := range values.locals {
		set(name, value, true)
	}
	if includePost {
		for name, value := range values.detailed.globals {
			if strings.HasPrefix(name, summaryArrayPrefix) || !strings.Contains(name, ":") {
				set(name, value, false)
			}
		}
	}
	parameters := summaryFunctionParameterTargets(function)
	if includePost {
		for index, value := range values.refs {
			if index < len(parameters) && index < len(function.RefParameters) && function.RefParameters[index] {
				set(parameters[index], value, true)
			}
		}
		for index, elements := range values.detailed.refElements {
			if index >= len(parameters) || index >= len(function.RefParameters) || !function.RefParameters[index] {
				continue
			}
			for suffix, value := range elements {
				base, ok := function.NamePolicy.Normalize(policy2.NameVariables, parameters[index])
				if ok {
					set(summaryArrayPrefix+base+suffix, value, true)
				}
			}
		}
	}
	return environment
}

func summaryGlobalDeclarations(declarations []proofsource.GlobalDeclaration, policies ...policy2.NamePolicy) map[string]bool {
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	counts := map[string]int{}
	for _, declaration := range declarations {
		digest := sha256.Sum256([]byte(declaration.Source))
		if declaration.Identity == "" || declaration.SHA256 != hex.EncodeToString(digest[:]) {
			continue
		}
		command, rest := sourceCommand(strings.TrimSpace(declaration.Source))
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		before, _, _ := strings.Cut(rest, ",")
		before, _, _ = strings.Cut(before, "=")
		fields := strings.Fields(before)
		if len(fields) == 0 {
			continue
		}
		name, ok := policy.Normalize(policy2.NameVariables, fields[len(fields)-1])
		if ok && name != "" {
			counts[name]++
		}
	}
	out := map[string]bool{}
	for name, count := range counts {
		out[name] = count == 1
	}
	return out
}

func summaryAuthenticatedGlobalSources(function SummaryFunction) []proofsource.GlobalDeclaration {
	if function.declarationIndexCurrent() {
		return function.declarationIndex.sources
	}
	if !function.RequireSourceDeclarations {
		return function.GlobalDeclarations
	}
	valid := make([]proofsource.GlobalDeclaration, 0, len(function.GlobalDeclarations))
	for _, declaration := range function.GlobalDeclarations {
		if function.Context != nil && declaration.SourceAuthority != nil &&
			declaration.SourceAuthority.BelongsTo(function.Context.SourceCatalog()) && declaration.SourceAuthority.Valid(declaration) {
			valid = append(valid, declaration)
		}
	}
	return valid
}

func summaryAuthenticatedGlobalDeclarations(function SummaryFunction) map[string]bool {
	if function.declarationIndexCurrent() {
		return function.declarationIndex.globals
	}
	return summaryGlobalDeclarations(summaryAuthenticatedGlobalSources(function), function.NamePolicy)
}

func summaryGlobalDeclarationsForFunction(function SummaryFunction) map[string]bool {
	globals := maps.Clone(summaryAuthenticatedGlobalDeclarations(function))
	locals := summarySourceLocalVariables(function)
	parameters := map[string]bool{}
	for _, target := range summaryFunctionParameterTargets(function) {
		if name, ok := function.NamePolicy.Normalize(policy2.NameVariables, target); ok && name != "" {
			parameters[name] = true
		}
	}
	for name, contract := range systemVariableContracts {
		if !contract.modeled || !contract.writable || contract.storage != systemVariableCharacter && !(contract.storage == systemVariableGlobal && (name == "COUNT" || name == "TARGET")) {
			continue
		}
		if normalized, ok := function.NamePolicy.Normalize(policy2.NameVariables, name); ok && normalized != "" && !locals[normalized] && (!parameters[normalized] || summaryGlobalFormal(function, normalized)) {
			globals[normalized] = true
		}
	}
	return globals
}
