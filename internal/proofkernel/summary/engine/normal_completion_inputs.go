package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	"crypto/sha256"
	"encoding/hex"
	"strings"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/completion"
)

type normalCompletionParameterInfo struct {
	kinds []value2.ValueKind
	refs  []bool
}

func makeNormalCompletionBoundPlan(function SummaryFunction) *completion.Plan {
	return makeNormalCompletionBoundPlanForRevision(function, SummaryFunctionRevision(function))
}

func makeNormalCompletionBoundPlanForRevision(
	function SummaryFunction,
	revision proofsource.Revision,
) *completion.Plan {
	expressions := newSummaryExpressionCache(function.NamePolicy)
	if !expressions.bindPolicies(function.NamePolicy, function.SyntaxPolicy) {
		return nil
	}
	program := compileSummaryProgram(function, nil, expressions)
	return makeNormalCompletionBoundPlanWithKernel(function, revision, program, Compile(function.CFG), expressions)
}

func makeNormalCompletionBoundPlanWithKernel(
	function SummaryFunction,
	revision proofsource.Revision,
	program summaryProgram,
	compiled *graph.CompiledCFG,
	expressions *summaryExpressionCache,
) *completion.Plan {
	if !normalCompletionHasFormalForBound(function) || function.ReturnDirective != "#FUNCTION" ||
		function.StringReturn || !verifySummarySignature(function) {
		return nil
	}
	for _, ref := range function.RefParameters {
		if ref {
			return nil
		}
	}
	parameterInfo, ok := normalCompletionParameterInfoFor(function)
	if !ok {
		return nil
	}
	constants := normalCompletionConstants(function)
	if expressions == nil || expressions.policy.Revision() != function.NamePolicy.Revision() ||
		expressions.syntax.Revision() != function.SyntaxPolicy.Revision() ||
		program.policy.Revision() != function.NamePolicy.Revision() ||
		program.syntax.Revision() != function.SyntaxPolicy.Revision() ||
		len(program.operations) != len(function.CFG.Nodes) || program.unsupported || program.unknown != 0 {
		return nil
	}
	for _, calls := range program.calls {
		if len(calls) != 0 {
			return nil
		}
	}
	if compiled == nil {
		return nil
	}
	name, nameOK := function.NamePolicy.Normalize(policy2.NameFunctions, function.Name)
	if !nameOK {
		return nil
	}
	definitionName, definitionOK := summaryFunctionDefinitionName(function)
	if !definitionOK {
		return nil
	}
	context := &summaryVerificationContext{
		expressions:    expressions,
		namePolicy:     function.NamePolicy,
		states:         map[string]summaryState{name: {summaryParameterMetadata: summaryParameterMetadata{parameters: summaryFunctionParameterTargets(function)}}},
		programs:       map[string]summaryProgram{name: program},
		compiled:       map[string]*graph.CompiledCFG{name: compiled},
		functionByName: map[string]SummaryFunction{name: function},
		callClaims:     map[string]bool{name: true}, nameCounts: map[string]int{name: 1},
		metadata: map[string]summaryParameterMetadata{name: newSummaryParameterMetadata(function)},
	}
	parameters := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	defaults, optional, contractsOK := normalCompletionParameterContracts(function, parameterInfo)
	if !contractsOK || len(defaults) != len(parameters) || len(optional) != len(parameters) {
		return nil
	}
	return completion.NewVerifier(completionView{context}, nil).BuildBoundPlan(name, completion.PlanData{
		Name: definitionName, Policy: function.NamePolicy, SourceHash: summarySourceRevisionHash(revision),
		Targets: parameters, Kinds: parameterInfo.kinds, Refs: function.RefParameters, Defaults: defaults,
		Optional: optional, Constants: constants,
	})
}

func normalCompletionFormalBase(function SummaryFunction, name string) bool {
	want, _, _ := strings.Cut(normalizeParameterTargetWithPolicy(name, function.NamePolicy), ":")
	if want == "" {
		return false
	}
	for _, target := range normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy) {
		base, _, _ := strings.Cut(target, ":")
		if base == want {
			return true
		}
	}
	return false
}

func normalCompletionParameterInfoFor(function SummaryFunction) (normalCompletionParameterInfo, bool) {
	targets := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete || len(function.RefParameters) != len(targets) {
		return normalCompletionParameterInfo{}, false
	}
	info := normalCompletionParameterInfo{kinds: make([]value2.ValueKind, len(targets)), refs: make([]bool, len(targets))}
	counts := make([]int, len(targets))
	for _, declaration := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		for index, target := range targets {
			base, _, _ := strings.Cut(target, ":")
			if parsed.name != base {
				continue
			}
			counts[index]++
			if !valid || parsed.global || parsed.constant || parsed.array {
				return normalCompletionParameterInfo{}, false
			}
			info.kinds[index], info.refs[index] = parsed.kind, parsed.ref
		}
	}
	for index, count := range counts {
		if count == 0 {
			base, _, _ := strings.Cut(targets[index], ":")
			contract, builtin := summaryWritableSystemVariable(base)
			if builtin && contract.storage == systemVariableLocal && !function.RefParameters[index] {
				info.kinds[index] = value2.IntegerValue
				if contract.stringValue {
					info.kinds[index] = value2.StringValue
				}
				continue
			}
		}
		if count != 1 || info.refs[index] != function.RefParameters[index] {
			return normalCompletionParameterInfo{}, false
		}
	}
	return info, true
}

func normalCompletionParameterContracts(function SummaryFunction, info normalCompletionParameterInfo) ([]string, []bool, bool) {
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return nil, nil, false
	}
	return normalCompletionParameterContractsWithDeclarations(function, info, declarations)
}

func normalCompletionParameterContractsWithDeclarations(function SummaryFunction, info normalCompletionParameterInfo, declarations []proofsource.GlobalDeclaration) ([]string, []bool, bool) {
	defaults, optional := summarySignatureParameterContractsFromHeader(function.Header)
	if len(defaults) != len(info.kinds) || len(optional) != len(info.kinds) {
		return nil, nil, false
	}
	targets := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	for _, declaration := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if !valid {
			continue
		}
		for index, target := range targets {
			base, _, _ := strings.Cut(target, ":")
			if parsed.name == base {
				optional[index] = true
			}
		}
	}
	for index, ref := range info.refs {
		if ref {
			optional[index] = false
		}
	}
	return defaults, optional, true
}

type normalCompletionDeclarationInfo struct {
	name     string
	kind     value2.ValueKind
	ref      bool
	constant bool
	global   bool
	array    bool
}

func normalCompletionDeclarationWithPolicy(source string, policy policy2.NamePolicy, profile value2.EngineProfile, syntax policy2.SyntaxPolicy) (normalCompletionDeclarationInfo, bool) {
	source, _, _ = strings.Cut(source, ";")
	command, rest, known := summaryEffectiveDeclarationCommand(source, profile, syntax)
	if command != "#DIM" && command != "#DIMS" {
		return normalCompletionDeclarationInfo{}, false
	}
	head, _, dimensions := strings.Cut(rest, ",")
	before, _, _ := strings.Cut(head, "=")
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return normalCompletionDeclarationInfo{}, false
	}
	name, nameOK := policy.Normalize(policy2.NameVariables, fields[len(fields)-1])
	if !nameOK {
		return normalCompletionDeclarationInfo{}, false
	}
	info := normalCompletionDeclarationInfo{name: name, array: dimensions}
	if command == "#DIM" {
		info.kind = value2.IntegerValue
	} else {
		info.kind = value2.StringValue
	}
	seen := map[string]bool{}
	for _, field := range fields[:len(fields)-1] {
		modifier := key(field)
		if seen[modifier] {
			return info, false
		}
		seen[modifier] = true
		switch modifier {
		case "DYNAMIC":
		case "REF":
			info.ref = true
		case "CONST":
			info.constant = true
		case "GLOBAL":
			info.global = true
		default:
			return info, false
		}
	}
	if !constIdentifier(info.name) {
		return info, false
	}
	return info, known
}

func normalCompletionConstantExpressionWithPolicy(source string, constants map[string]int, policy policy2.NamePolicy) (int, bool) {
	expressions := newSummaryExpressionCache(policy)
	expression, ok := expressions.parse(strings.TrimSpace(source))
	if !ok || !normalCompletionConstantTree(expression, constants) {
		return 0, false
	}
	result := evalCompactSourceConstantResultWithConstants(expression, constants)
	return result.Value.Min, result.State == pksyntax.ConstantKnown && result.Value.Kind == value2.IntegerValue && result.Value.Constant()
}

func normalCompletionConstantTree(expression summaryExprRef, constants map[string]int) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger:
		return true
	case sourceIdentifier:
		name, ok := expression.arena.policy.Normalize(policy2.NameVariables, expression.symbol())
		if !ok {
			return false
		}
		_, ok = constants[name]
		return ok
	case sourceUnary:
		return normalCompletionConstantTree(expression.child(node.left), constants)
	case sourceBinary:
		return normalCompletionConstantTree(expression.child(node.left), constants) &&
			normalCompletionConstantTree(expression.child(node.right), constants)
	case sourceConditional:
		return normalCompletionConstantTree(expression.child(node.left), constants) &&
			normalCompletionConstantTree(expression.child(node.right), constants) &&
			normalCompletionConstantTree(expression.child(node.third), constants)
	default:
		return false
	}
}

func normalCompletionInputNames(expression summaryExprRef, names map[string]bool) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
		name, ok := expression.arena.policy.Normalize(policy2.NameVariables, expression.symbol())
		if !ok {
			return false
		}
		names[name] = true
		return true
	case sourceInteger:
		return true
	case sourceUnary:
		return normalCompletionInputNames(expression.child(node.left), names)
	case sourceBinary:
		return normalCompletionInputNames(expression.child(node.left), names) && normalCompletionInputNames(expression.child(node.right), names)
	case sourceConditional:
		return normalCompletionInputNames(expression.child(node.left), names) &&
			normalCompletionInputNames(expression.child(node.right), names) &&
			normalCompletionInputNames(expression.child(node.third), names)
	default:
		return false
	}
}

func normalCompletionHasFormalForBound(function SummaryFunction) bool {
	parameters := make(map[string]bool, len(function.ParameterTargets)*2)
	for _, target := range normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy) {
		base, _, _ := strings.Cut(target, ":")
		parameters[base], parameters[target] = true, true
	}
	expressions := newSummaryExpressionCache(function.NamePolicy)
	for _, node := range function.CFG.Nodes {
		command, _ := sourceCommand(strings.TrimSpace(node.Source))
		if command != "FOR" {
			continue
		}
		parts, ok := sourceForHeader(node.Source)
		if !ok {
			continue
		}
		for _, source := range parts[1:] {
			expression, parsed := expressions.parse(strings.TrimSpace(source))
			if !parsed {
				continue
			}
			names := make(map[string]bool)
			if !normalCompletionInputNames(expression, names) {
				continue
			}
			for name := range names {
				if parameters[name] {
					return true
				}
			}
		}
	}
	return false
}

func normalCompletionConstants(function SummaryFunction) map[string]int {
	constants := make(map[string]int)
	ambiguous := make(map[string]bool)
	add := func(source string) {
		name, value, ok := normalCompletionConstantDeclarationWithPolicy(source, function.NamePolicy)
		if !ok {
			return
		}
		if ambiguous[name] {
			return
		}
		if _, exists := constants[name]; exists {
			delete(constants, name)
			ambiguous[name] = true
			return
		}
		constants[name] = value
	}
	globalCounts := make(map[string]int, len(function.GlobalDeclarations))
	globalValid := true
	identities := make(map[string]bool, len(function.GlobalDeclarations))
	for _, declaration := range function.GlobalDeclarations {
		name := summaryDeclarationName(declaration.Source, function.NamePolicy)
		if name != "" {
			globalCounts[name]++
		}
		digest := sha256.Sum256([]byte(declaration.Source))
		if strings.TrimSpace(declaration.Identity) == "" || declaration.SHA256 != hex.EncodeToString(digest[:]) || identities[declaration.Identity] ||
			function.RequireSourceDeclarations && (function.Context == nil || declaration.SourceAuthority == nil || !declaration.SourceAuthority.BelongsTo(function.Context.SourceCatalog()) || !declaration.SourceAuthority.Valid(declaration)) {
			globalValid = false
			continue
		}
		identities[declaration.Identity] = true
	}
	if globalValid {
		for _, declaration := range function.GlobalDeclarations {
			add(declaration.Source)
		}
	}
	for name, count := range globalCounts {
		if count != 1 {
			delete(constants, name)
			ambiguous[name] = true
		}
	}
	localDeclarations, sourceComplete := summaryFunctionSourceDeclarations(function)
	localCounts := make(map[string]int, len(localDeclarations))
	localConstants := make(map[string]int)
	localAmbiguous := make(map[string]bool)
	for _, declaration := range localDeclarations {
		source := declaration.Source
		parsed, declarationValid := normalCompletionDeclarationWithPolicy(source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		name := parsed.name
		if name == "" {
			continue
		}
		localCounts[name]++
		if !declarationValid {
			continue
		}
		constName, value, ok := normalCompletionConstantDeclarationWithPolicy(source, function.NamePolicy)
		if !ok {
			continue
		}
		if localAmbiguous[constName] || localConstantsHas(localConstants, constName) {
			delete(localConstants, constName)
			localAmbiguous[constName] = true
			continue
		}
		localConstants[constName] = value
	}
	if !sourceComplete {
		localCounts = nil
		localConstants = nil
		localAmbiguous = nil
	}
	for name := range localCounts {
		delete(constants, name)
	}
	for name, value := range localConstants {
		if !localAmbiguous[name] && localCounts[name] == 1 {
			constants[name] = value
		}
	}
	for _, target := range summaryFunctionParameterTargets(function) {
		target = normalizeParameterTargetWithPolicy(target, function.NamePolicy)
		base, _, _ := strings.Cut(target, ":")
		delete(constants, base)
		delete(constants, target)
	}
	for name := range globalCounts {
		if localCounts[name] > 1 || localCounts[name] == 1 && !localConstantsHas(localConstants, name) {
			delete(constants, name)
		}
	}
	return detachNormalCompletionConstants(constants, ambiguous)
}

func detachNormalCompletionConstants(constants map[string]int, ambiguous map[string]bool) map[string]int {
	for name := range ambiguous {
		delete(constants, name)
	}
	detached := make(map[string]int, len(constants))
	for name, value := range constants {
		detached[strings.Clone(name)] = value
	}
	return detached
}

func localConstantsHas(values map[string]int, name string) bool {
	_, ok := values[name]
	return ok
}

func normalCompletionConstantDeclarationWithPolicy(source string, policy policy2.NamePolicy) (string, int, bool) {
	source, _, _ = strings.Cut(source, ";")
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" {
		return "", 0, false
	}
	equal := constDeclarationEqual(rest)
	if equal < 0 {
		return "", 0, false
	}
	head := strings.TrimSpace(rest[:equal])
	fields := strings.Fields(head)
	if len(fields) != 2 || key(fields[0]) != "CONST" || !constIdentifier(fields[1]) {
		return "", 0, false
	}
	name, value, ok := proofsource.ParseConstDeclaration(source, policy)
	return name, value, ok
}
