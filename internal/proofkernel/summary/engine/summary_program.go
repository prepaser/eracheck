package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type summaryAssignmentOp struct {
	target    summaryExprRef
	value     summaryExprRef
	operator  string
	valid     bool
	rawString bool
}

type summaryOperation struct {
	source         string
	command        string
	target         string
	inactive       bool
	operandUnknown bool
	assignment     summaryAssignmentOp
	expression     summaryExprRef
	first          uint32
	count          uint16
	mutationFirst  uint32
	mutationCount  uint16
	effects        uint64
	unknown        uint64
	writes         uint8
	unknownCall    bool
	callPaths      summaryCallPaths
	countWrite     bool
}

// summaryCallPaths is source-owned metadata. It is computed once with the
// operation and reused by every summary transfer.
type summaryCallPaths struct {
	live map[string]bool
	dead map[string]bool
}

type summaryProgram struct {
	assignmentTypes    summaryAssignmentTypes
	policy             policy2.NamePolicy
	syntax             policy2.SyntaxPolicy
	profile            value2.EngineProfile
	authority          *graph.CFGAuthority
	available          map[string]bool
	operations         []summaryOperation
	operands           []summaryExprRef
	mutations          []uint64
	footprint          []mutation2.MutationTarget
	bodyFootprint      []mutation2.MutationTarget
	calls              map[int][]SummaryCall
	callSites          map[int][]summaryMutationCallSite
	effects            uint64
	unknown            uint64
	writes             uint8
	unsupported        bool
	mutation           summaryMutationContext
	live               []bool
	scopedLocalWrites  []string
	scopedLocalUnknown bool
}

type summaryMutationCallSite struct {
	target  string
	actuals []summaryExprRef
	first   uint32
	count   uint16
}

func compileSummaryProgram(
	function SummaryFunction,
	states map[string]summaryState,
	expressions *summaryExpressionCache,
) summaryProgram {
	program := summaryProgram{
		policy:     function.NamePolicy,
		syntax:     function.SyntaxPolicy,
		profile:    function.Profile,
		authority:  function.CFG.Authority,
		available:  function.CFG.Available,
		operations: make([]summaryOperation, len(function.CFG.Nodes)),
		calls:      map[int][]SummaryCall{},
	}
	if !expressions.bindPolicies(function.NamePolicy, function.SyntaxPolicy) {
		program.unsupported, program.unknown, program.writes = true, summaryUnknownEffects, summaryUnknownAllWrites
		program.footprint = append([]mutation2.MutationTarget(nil), unknownMutableMutations...)
		program.scopedLocalUnknown = true
		return program
	}
	sourceCFG := graph.CFGCertificate{NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, FunctionIdentity: function.CFG.FunctionIdentity, Nodes: make([]graph.Node, len(function.CFG.Nodes))}
	for i, node := range function.CFG.Nodes {
		sourceCFG.Nodes[i].Source = node.Source
	}
	program.live = Reachable(sourceCFG)
	mutationContext := newSummaryMutationContext(function, states)
	program.mutation = mutationContext
	program.scopedLocalWrites = summaryScopedLocalParameterWrites(function)
	certificate := function.CFG
	certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile = function.NamePolicy, function.SyntaxPolicy, function.Profile
	options := formAuthOptions(certificate)
	for at, raw := range function.CFG.Nodes {
		node := graph.AuthenticateNodeWithOptions(raw, options)
		program.compileSourceOperation(at, node, function, states, expressions, mutationContext)
	}
	program.bindCountLoopWrites(function)
	program.assignmentTypes = summaryAssignmentTypes{}
	program.footprint = append(program.footprint, unknownMutationsForWrites(program.writes)...)
	program.bodyFootprint = append([]mutation2.MutationTarget(nil), program.footprint...)
	program.footprint = append(program.footprint, summaryFormalMutations(function)...)
	program.footprint = mutation2.CanonicalMutationTargetsInPlaceWithPolicy(program.footprint, function.NamePolicy)
	if !verifySummarySignature(function) {
		program.footprint = append([]mutation2.MutationTarget(nil), unknownMutableMutations...)
	}
	return program
}

func (p *summaryProgram) bindCountLoopWrites(function SummaryFunction) {
	var loops []bool
	parameters := summaryFunctionParameterTargets(function)
	for at := range p.operations {
		op := &p.operations[at]
		switch op.command {
		case "REPEAT":
			op.countWrite = true
			loops = append(loops, true)
		case "FOR":
			count := false
			if operands := p.operationOperands(*op); len(operands) > 0 && operands[0].valid() {
				name, known := function.NamePolicy.Normalize(policy2.NameVariables, operands[0].symbol())
				parameter := summaryParameterIndex(parameters, name, function.NamePolicy)
				count = known && name == "COUNT" || parameter >= 0 && parameter < len(function.RefParameters) && function.RefParameters[parameter]
			}
			op.countWrite = count
			loops = append(loops, count)
		case "WHILE", "DO":
			loops = append(loops, false)
		case "BREAK", "NEXT", "REND":
			if len(loops) > 0 {
				op.countWrite = loops[len(loops)-1]
			}
		}
		switch op.command {
		case "NEXT", "REND", "WEND", "LOOP":
			if len(loops) > 0 {
				loops = loops[:len(loops)-1]
			}
		}
	}
}

func (p *summaryProgram) compileSourceOperation(
	at int,
	node graph.Node,
	function SummaryFunction,
	states map[string]summaryState,
	expressions *summaryExpressionCache,
	mutation summaryMutationContext,
) {
	source := compileAuthenticatedOperation(node, expressions, function.NamePolicy, function.Debug, function.Profile)
	op, unsupported := p.prepareSummaryOperation(function, source, expressions)
	unsupported = p.appendOperationCalls(at, &op, states, mutation) || unsupported
	p.appendOperationMutations(&op, source, function, unsupported)
	op.callPaths = summaryCallPathsForOperation(op, p.operationOperands(op), p.policy, p.profile, states)
	if p.live[at] {
		writes, unknownScoped := summaryScopedLocalOperationFootprint(source, function)
		p.scopedLocalWrites = append(p.scopedLocalWrites, writes...)
		p.scopedLocalUnknown = p.scopedLocalUnknown || unknownScoped
		p.unsupported = p.unsupported || unsupported
		p.appendOperationFootprint(op, source, mutation)
		p.addMutationCallSites(at, op, states, mutation.globals, mutation.locals)
		p.effects |= op.effects
		p.unknown |= op.unknown
		p.writes |= op.writes
	}
	p.operations[at] = op
}

func (p *summaryProgram) prepareSummaryOperation(
	function SummaryFunction,
	source summarySourceOperation,
	expressions *summaryExpressionCache,
) (summaryOperation, bool) {
	op := source.summaryOperation()
	if op.inactive {
		return op, false
	}
	if assignment, ok := summaryExactNamedSetter(function, source, expressions); ok {
		op.assignment = assignment
	}
	kind := p.assignmentTypes.assignmentKind(function, op.assignment)
	op.assignment.rawString = op.assignment.valid && (kind == summaryDeclarationString || kind == summaryDeclarationUncertainString)
	if kind == summaryDeclarationString && source.kind == summarySourceAssignmentOperation {
		if text, plain := summaryStaticForm(source.assignment.rhs, expressions, function.NamePolicy); plain {
			source.assignment.valid = true
			op.assignment.valid = true
			op.assignment.rawString = true
			arena := &expressions.arena
			id := arena.impl.Add(pksyntax.Node{Kind: pksyntax.String, Symbol: arena.impl.Intern(text)})
			arena.sync()
			op.assignment.value = summaryExprRef{arena: arena, id: id}
		}
	}
	if source.assignment.rawCall && (!op.assignment.rawString || !p.assignmentTypes.exactRawCall(function, source.assignment)) {
		source.assignment.valid = false
		op.assignment.valid = false
	}
	if source.command == "RETURNF" && len(source.operands) == 1 {
		op.expression = source.operands[0].expression
	}
	p.appendOperationOperands(&op, source.operands)
	op.effects, op.unknown, op.writes = source.effectsWithProfile(op, function.Profile)
	if op.assignment.valid {
		addSummaryExpressionEffectsWithProfile(&op, op.assignment.target, function.Profile)
		addSummaryExpressionEffectsWithProfile(&op, op.assignment.value, function.Profile)
	} else {
		for _, operand := range p.operationOperands(op) {
			addSummaryExpressionEffectsWithProfile(&op, operand, function.Profile)
		}
	}
	op.writes |= summaryOperationDynamicNamedSetterWrites(op, p.operationOperands(op))
	unsupported := summaryUnsupportedExecutableOperationWithProfile(source, function.Profile)
	if unsupported {
		widenSummaryUnsupportedOperation(&op)
	}
	return op, unsupported
}

func summaryStaticForm(source string, expressions *summaryExpressionCache, names policy2.NamePolicy) (string, bool) {
	var parts []runtimelex.FormPart
	ok := runtimelex.WalkForm(source, func(part runtimelex.FormPart) bool {
		parts = append(parts, part)
		return true
	})
	if !ok {
		return "", false
	}
	var out strings.Builder
	for i, part := range parts {
		switch part.Kind {
		case runtimelex.FormLiteral:
			text := part.Text
			if i == 0 {
				text = strings.TrimLeft(text, " \t")
			}
			if i == len(parts)-1 {
				text = strings.TrimRight(text, " \t")
			}
			out.WriteString(text)
		case runtimelex.FormNumeric, runtimelex.FormString:
			if strings.Contains(part.Text, `@"`) {
				return "", false
			}
			expression, parsed := expressions.parse(strings.TrimSpace(part.Text))
			if !parsed || !summaryStaticExpression(expression.syntaxRef()) {
				return "", false
			}
			value, state := pksyntax.EvaluateConstant(expression.syntaxRef(), nil, names)
			if state != pksyntax.ConstantKnown {
				return "", false
			}
			if part.Kind == runtimelex.FormNumeric && value.Constant() {
				out.WriteString(strconv.Itoa(value.Min))
			} else if part.Kind == runtimelex.FormString && value.Kind == value2.StringValue {
				out.WriteString(value.Text)
			} else {
				return "", false
			}
		default:
			return "", false
		}
	}
	return out.String(), true
}

func summaryStaticExpression(expression pksyntax.Ref) bool {
	node := expression.Node()
	switch node.Kind {
	case pksyntax.Integer, pksyntax.String:
		return true
	case pksyntax.Unary:
		return summaryStaticExpression(expression.Child(node.Left))
	case pksyntax.Binary:
		return summaryStaticExpression(expression.Child(node.Left)) && summaryStaticExpression(expression.Child(node.Right))
	case pksyntax.Conditional:
		return summaryStaticExpression(expression.Child(node.Left)) && summaryStaticExpression(expression.Child(node.Right)) && summaryStaticExpression(expression.Child(node.Third))
	default:
		return false
	}
}

func (types *summaryAssignmentTypes) exactRawCall(function SummaryFunction, assignment summarySourceAssignment) bool {
	if !function.RequireSourceDeclarations || function.Context == nil || function.CFG.Authority == nil ||
		!assignment.target.expression.valid() || assignment.target.expression.node().kind != sourceIdentifier || !assignment.value.valid() {
		return false
	}
	catalog := function.Context.SourceCatalog()
	if catalog == nil || !function.CFG.Authority.Valid() || function.CFG.Authority.Catalog() != catalog ||
		!catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	name, ok := function.NamePolicy.Normalize(policy2.NameVariables, assignment.target.expression.symbol())
	if !ok || name == "" || len(catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
		return false
	}
	if types.rawDestinations == nil || !catalog.HasPrivateSnapshot() {
		declarations, complete := summaryFunctionSourceDeclarations(function)
		if !complete {
			return false
		}
		types.rawDestinations = make(map[string]bool, len(declarations))
		seen := make(map[string]bool, len(declarations))
		for _, declaration := range declarations {
			candidate := summaryDeclarationName(declaration.Source, function.NamePolicy)
			if candidate == "" {
				continue
			}
			command, rest, known := summaryEffectiveDeclarationCommand(declaration.Source, function.Profile, function.SyntaxPolicy)
			types.rawDestinations[candidate] = !seen[candidate] && known && command == "#DIMS" &&
				function.NamePolicy.Equal(policy2.NameVariables, strings.TrimSpace(rest), candidate)
			seen[candidate] = true
		}
	}
	if !types.rawDestinations[name] {
		return false
	}
	target, ok := function.NamePolicy.Normalize(policy2.NameFunctions, assignment.value.symbol())
	if !ok || target == "" {
		return false
	}
	valid, cached := types.rawCallees[target]
	if !cached || !catalog.HasPrivateSnapshot() {
		callee, present := CurrentSourceFunction(function.CFG.Authority, target)
		valid = present && callee.ReturnDirective == "#FUNCTION" && len(callee.Parameters) == 0
		if types.rawCallees == nil {
			types.rawCallees = make(map[string]bool)
		}
		types.rawCallees[target] = valid
	}
	return valid &&
		function.CFG.Authority.Valid() && function.CFG.Authority.Catalog() == catalog &&
		(catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

type summaryDeclarationType uint8

const (
	summaryDeclarationAmbiguous summaryDeclarationType = iota
	summaryDeclarationNumeric
	summaryDeclarationString
	summaryDeclarationUncertainString
)

type summaryAssignmentTypes struct {
	locals          map[string]summaryDeclarationType
	parameters      map[string]bool
	globals         map[string]summaryDeclarationType
	rawDestinations map[string]bool
	rawCallees      map[string]bool
}

func summaryEffectiveDeclarationCommand(source string, profile value2.EngineProfile, syntax policy2.SyntaxPolicy) (string, string, bool) {
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" && command != "#DIMS" {
		return command, rest, true
	}
	fields := strings.Fields(source)
	if len(fields) == 0 || fields[0] == command {
		return command, rest, true
	}
	if profile == value2.EngineEmuera1824 {
		for _, r := range fields[0] {
			if r > 127 {
				return command, rest, false
			}
		}
	} else if policy2.OrdinalIgnoreCaseFold(fields[0]) != command {
		return command, rest, false
	}
	if profile == value2.EngineCommon {
		return command, rest, false
	}
	syntax = syntax.Effective()
	if syntax.CaseSensitive || profile == value2.EngineEmuera1824 && syntax.CommandCaseSensitive {
		return command, rest, false
	}
	if command == "#DIM" {
		return command, rest, true
	}
	switch profile {
	case value2.EngineEmueraEM:
		return "#DIM", rest, true
	case value2.EngineEmuera1824:
		return command, rest, true
	default:
		return command, rest, false
	}
}

func addSummaryDeclarationType(types map[string]summaryDeclarationType, source string, function SummaryFunction) {
	command, _, known := summaryEffectiveDeclarationCommand(source, function.Profile, function.SyntaxPolicy)
	if command != "#DIM" && command != "#DIMS" {
		return
	}
	name := summaryDeclarationName(source, function.NamePolicy)
	if name == "" {
		return
	}
	if _, exists := types[name]; exists {
		types[name] = summaryDeclarationAmbiguous
		return
	}
	kind := summaryDeclarationNumeric
	if !known {
		kind = summaryDeclarationUncertainString
	} else if command == "#DIMS" {
		kind = summaryDeclarationString
	}
	types[name] = kind
}

func (types *summaryAssignmentTypes) assignmentKind(function SummaryFunction, assignment summaryAssignmentOp) summaryDeclarationType {
	if assignment.operator != "=" || !assignment.target.valid() {
		return summaryDeclarationAmbiguous
	}
	node := assignment.target.node()
	if node.kind != sourceIdentifier && node.kind != sourceArray {
		return summaryDeclarationAmbiguous
	}
	name, ok := function.NamePolicy.Normalize(policy2.NameVariables, assignment.target.symbol())
	if !ok {
		return summaryDeclarationAmbiguous
	}
	if types.locals == nil {
		types.locals = make(map[string]summaryDeclarationType, len(function.Declarations))
		for _, declaration := range function.Declarations {
			addSummaryDeclarationType(types.locals, declaration, function)
		}
	}
	if kind := types.locals[name]; kind != summaryDeclarationAmbiguous {
		return kind
	}
	if types.parameters == nil {
		parameters := summaryFunctionParameterTargets(function)
		kinds := summaryParameterKinds(function)
		types.parameters = make(map[string]bool, len(parameters))
		for index, target := range parameters {
			base, _, _ := strings.Cut(target, ":")
			if _, exists := types.parameters[base]; !exists {
				types.parameters[base] = index < len(kinds) && kinds[index] == value2.StringValue
			}
		}
	}
	if stringValue, found := types.parameters[name]; found {
		if stringValue {
			return summaryDeclarationUncertainString
		}
		return summaryDeclarationNumeric
	}
	if contract, system := summarySystemVariable(name); system {
		if contract.stringValue {
			return summaryDeclarationString
		}
		return summaryDeclarationNumeric
	}
	if types.globals == nil {
		types.globals = make(map[string]summaryDeclarationType, len(function.GlobalDeclarations))
		for _, declaration := range function.GlobalDeclarations {
			addSummaryDeclarationType(types.globals, declaration.Source, function)
		}
	}
	return types.globals[name]
}

func (p *summaryProgram) appendOperationOperands(op *summaryOperation, source []summarySourceOperand) {
	if op.assignment.valid {
		return
	}
	op.first, op.count = uint32(len(p.operands)), uint16(len(source))
	for _, operand := range source {
		p.operands = append(p.operands, operand.expression)
	}
}

func widenSummaryUnsupportedOperation(op *summaryOperation) {
	op.unknownCall = true
	op.unknown |= summaryUnknownEffects
	op.writes |= summaryUnknownAllWrites
}

func (p *summaryProgram) appendOperationMutations(
	op *summaryOperation,
	source summarySourceOperation,
	function SummaryFunction,
	unsupported bool,
) {
	parameters := summaryFunctionParameterTargets(function)
	mutations := source.refMutations(parameters, function.RefParameters, function.NamePolicy)
	if unsupported {
		mutations = summaryAllRefMutationWords(parameters, function.RefParameters, function.NamePolicy)
	}
	op.mutationFirst, op.mutationCount = uint32(len(p.mutations)), uint16(len(mutations))
	p.mutations = append(p.mutations, mutations...)
}

func (p *summaryProgram) appendOperationFootprint(
	op summaryOperation,
	source summarySourceOperation,
	mutation summaryMutationContext,
) {
	p.footprint = appendSummaryDirectMutationTargets(p.footprint, source, mutation)
	if key(op.command) == "SETVAR" && op.assignment.valid {
		p.footprint = mutation.appendClassified(p.footprint, op.assignment.target)
	}
}

func (p *summaryProgram) appendOperationCalls(
	at int,
	op *summaryOperation,
	states map[string]summaryState,
	mutation summaryMutationContext,
) bool {
	calls, unknown := summaryOperationCallsWithProfile(*op, p.operationOperands(*op), states, mutation.globals, mutation.locals, []policy2.NamePolicy{p.policy}, p.profile)
	if unknown {
		widenSummaryUnsupportedOperation(op)
	}
	if len(calls) > 0 {
		if summaryDirectCallCommand(key(op.command), p.profile) && strings.HasPrefix(key(op.command), "TRY") {
			for index := range calls {
				if calls[index].Optional {
					target, ok := p.policy.Normalize(policy2.NameFunctions, calls[index].Target)
					calls[index].DefinitelyPresent = ok && functionAvailableFor(target, p.available, p.authority, p.policy, p.syntax)
				}
			}
		}
		p.calls[at] = calls
	}
	return unknown
}

func summaryUnsupportedExecutableOperationWithProfile(op summarySourceOperation, profile value2.EngineProfile) bool {
	if op.inactive {
		return false
	}
	if op.operandUnknown {
		return true
	}
	if op.kind != summarySourceCommandOperation {
		return false
	}
	if command := key(op.command); command == "TRYCALLLIST" || command == "TRYJUMPLIST" {
		return true
	}
	command := key(op.command)
	if summaryStructuralCommand(command) || summaryIntrinsicMutationCommand(command) || summaryDirectCallCommand(command, profile) {
		return false
	}
	contract, known := verifierCommandContract(command, profile, summarySourceOperationArity(op))
	return !known || contract.Disposition != "modeled" || runtimeEvaluatesSource(command, contract)
}

func summaryIntrinsicMutationCommand(command string) bool {
	return command == "INC" || command == "DEC"
}

func summaryStructuralCommand(command string) bool {
	return command == "" || strings.HasPrefix(command, "#") || contracts.ExecutionFor(command).SummaryStructural
}

func summaryAllRefMutationWords(parameters []string, refs []bool, policies ...policy2.NamePolicy) []uint64 {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	bits := summaryMutationBits{parameters: parameters, refs: refs, policy: policy}
	bits.markAll()
	return bits.words()
}

func (p *summaryProgram) addMutationCallSites(
	at int,
	op summaryOperation,
	states map[string]summaryState,
	globals, locals map[string]bool,
) {
	sites := summaryMutationCallSites(
		op, p.operationOperands(op), states, globals, locals, p.mutation, &p.footprint, p.policy,
	)
	if summaryDirectCallCommand(key(op.command), p.profile) && len(sites) > 0 && sites[0].target == keyWithPolicy(op.target, p.policy, policy2.NameFunctions) && op.count > 0 {
		sites[0].actuals = nil
		sites[0].first, sites[0].count = op.first+1, op.count-1
	}
	if len(sites) > 0 {
		if p.callSites == nil {
			p.callSites = map[int][]summaryMutationCallSite{}
		}
		p.callSites[at] = sites
	}
}

func (p summaryProgram) callSiteActuals(site summaryMutationCallSite) []summaryExprRef {
	if site.actuals != nil {
		return site.actuals
	}
	end := uint64(site.first) + uint64(site.count)
	if end > uint64(len(p.operands)) {
		return nil
	}
	return p.operands[site.first:uint32(end)]
}

func (p summaryProgram) operationOperands(op summaryOperation) []summaryExprRef {
	end := uint64(op.first) + uint64(op.count)
	if end > uint64(len(p.operands)) {
		return nil
	}
	return p.operands[op.first:uint32(end)]
}

func (p summaryProgram) operationMutations(op summaryOperation) []uint64 {
	end := uint64(op.mutationFirst) + uint64(op.mutationCount)
	if end > uint64(len(p.mutations)) {
		return nil
	}
	return p.mutations[op.mutationFirst:uint32(end)]
}

func summaryCallPathsForOperation(
	op summaryOperation,
	operands []summaryExprRef,
	policy policy2.NamePolicy,
	profile value2.EngineProfile,
	states ...map[string]summaryState,
) summaryCallPaths {
	live, dead := summaryOperationCallPathsWithStates(op, operands, policy, profile, states...)
	return summaryCallPaths{live: live, dead: dead}
}

func (p summaryProgram) operationCallPaths(at int, policies ...policy2.NamePolicy) summaryCallPaths {
	if at < 0 || at >= len(p.operations) {
		return summaryCallPaths{}
	}
	op := p.operations[at]
	if op.callPaths.live == nil && op.callPaths.dead == nil {
		policy := p.policy
		if len(policies) != 0 {
			policy = policies[0]
		}
		return summaryCallPathsForOperation(op, p.operationOperands(op), policy, p.profile)
	}
	return op.callPaths
}

func summaryOperationEffects(op summaryOperation) (uint64, uint64, uint8) {
	contract, ok := verifierCommandMetadata(op.command)
	return summaryOperationEffectsFromContract(op, contract, ok)
}

func summaryOperationEffectsWithProfile(op summaryOperation, profile value2.EngineProfile, arity int) (uint64, uint64, uint8) {
	contract, ok := verifierCommandContract(op.command, profile, arity)
	return summaryOperationEffectsFromContract(op, contract, ok)
}

func summaryOperationEffectsFromContract(op summaryOperation, contract contracts.Contract, ok bool) (uint64, uint64, uint8) {
	var effects, unknown uint64
	if ok {
		mask := summaryEffectMask(contract.Effect)
		if contract.Disposition == "modeled" {
			effects |= mask
		} else if mask != 0 {
			unknown |= mask
		}
	}
	if op.assignment.valid {
		if !op.assignment.target.valid() {
			return effects, unknown, summaryUnknownMutableWrite
		}
		if summaryEngineVariable(op.assignment.target.symbol()) {
			effects |= summaryEffectEngine
		}
	}
	return effects, unknown, 0
}

func addSummaryExpressionEffectsWithProfile(op *summaryOperation, expression summaryExprRef, profile value2.EngineProfile) {
	if !expression.valid() {
		return
	}
	node := expression.node()
	if node.kind == sourceBinary && contracts.BinaryFor(expression.symbol()).Lazy {
		addSummaryExpressionEffectsWithProfile(op, expression.child(node.left), profile)
		if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok {
			if _, skipped := pksyntax.ShortCircuit(expression.symbol(), value); skipped {
				return
			}
		}
		addSummaryExpressionEffectsWithProfile(op, expression.child(node.right), profile)
		return
	}
	if node.kind == sourceConditional {
		addSummaryExpressionEffectsWithProfile(op, expression.child(node.left), profile)
		if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok && value.Constant() {
			if value.Min != 0 {
				addSummaryExpressionEffectsWithProfile(op, expression.child(node.right), profile)
			} else {
				addSummaryExpressionEffectsWithProfile(op, expression.child(node.third), profile)
			}
			return
		}
		addSummaryExpressionEffectsWithProfile(op, expression.child(node.right), profile)
		addSummaryExpressionEffectsWithProfile(op, expression.child(node.third), profile)
		return
	}
	if node.kind == sourceCall {
		if contract, ok := verifierContractForCall(expression.symbol(), contracts.VerifierMethodKind, profile, int(node.count)); ok {
			mask := summaryEffectMask(contract.Effect)
			if contract.Disposition == "modeled" {
				op.effects |= mask
			} else {
				op.unknown |= mask
			}
		}
	}
	addSummaryExpressionEffectsWithProfile(op, expression.child(node.left), profile)
	addSummaryExpressionEffectsWithProfile(op, expression.child(node.right), profile)
	addSummaryExpressionEffectsWithProfile(op, expression.child(node.third), profile)
	for i := range int(node.count) {
		addSummaryExpressionEffectsWithProfile(op, expression.arg(i), profile)
	}
}

func summaryOperationDynamicNamedSetterWrites(op summaryOperation, operands []summaryExprRef) uint8 {
	if key(op.command) == "SETVAR" && op.assignment.valid {
		return 0
	}
	if summaryDynamicNamedVariableSetter(key(op.command)) {
		return summaryUnknownMutableWrite
	}
	if op.assignment.valid {
		if summaryExpressionHasDynamicNamedSetter(op.assignment.target) ||
			summaryExpressionHasDynamicNamedSetter(op.assignment.value) {
			return summaryUnknownMutableWrite
		}
		return 0
	}
	for _, operand := range operands {
		if summaryExpressionHasDynamicNamedSetter(operand) {
			return summaryUnknownMutableWrite
		}
	}
	return 0
}

func summaryExactNamedSetter(
	function SummaryFunction,
	source summarySourceOperation,
	expressions *summaryExpressionCache,
) (summaryAssignmentOp, bool) {
	if source.kind != summarySourceCommandOperation || key(source.command) != "SETVAR" || len(source.operands) != 2 ||
		!source.operands[0].valid || !source.operands[1].valid {
		return summaryAssignmentOp{}, false
	}
	targetValue, targetKnown := evalCompactSourceConstant(source.operands[0].expression)
	value, valueKnown := evalCompactSourceConstant(source.operands[1].expression)
	if !targetKnown || targetValue.Kind != value2.StringValue || !valueKnown || !value.Tracked() {
		return summaryAssignmentOp{}, false
	}
	target := targetValue.Text
	name, _ := mutation2.TargetShape(target)
	if !summaryGlobalDeclarationsForFunction(function)[name] ||
		mutation2.VerifyRuntimeMutation(mutation2.RuntimeMutationClaim{
			Source: source.source, Target: target, Kind: mutation2.RuntimeMutationNamedSetVar, NamePolicy: function.NamePolicy,
		}, summaryMutationDeclarationEvidence(function.GlobalDeclarations)) != mutation2.RuntimeMutationCertified {
		return summaryAssignmentOp{}, false
	}
	targetExpression, ok := expressions.parse(target)
	if !ok {
		return summaryAssignmentOp{}, false
	}
	return summaryAssignmentOp{
		target: targetExpression, value: source.operands[1].expression, operator: "=", valid: true,
	}, true
}

func summaryMutationDeclarationEvidence(declarations []proofsource.GlobalDeclaration) []mutation2.MutationDeclaration {
	var result []mutation2.MutationDeclaration
	for _, declaration := range declarations {
		digest := sha256.Sum256([]byte(declaration.Source))
		if declaration.Identity == "" || declaration.SHA256 != hex.EncodeToString(digest[:]) {
			continue
		}
		name := summaryDeclarationName(declaration.Source)
		if name != "" {
			result = append(result, mutation2.MutationDeclaration{Name: name, Source: declaration.Source})
		}
	}
	return result
}

func summaryExpressionHasDynamicNamedSetter(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall && summaryDynamicNamedVariableSetter(key(expression.symbol())) {
		return true
	}
	if summaryExpressionHasDynamicNamedSetter(expression.child(node.left)) ||
		summaryExpressionHasDynamicNamedSetter(expression.child(node.right)) ||
		summaryExpressionHasDynamicNamedSetter(expression.child(node.third)) {
		return true
	}
	for i := range int(node.count) {
		if summaryExpressionHasDynamicNamedSetter(expression.arg(i)) {
			return true
		}
	}
	return false
}

func summaryOperationCalls(
	op summaryOperation,
	operands []summaryExprRef,
	states map[string]summaryState,
	globals, locals map[string]bool,
	policies ...policy2.NamePolicy,
) ([]SummaryCall, bool) {
	return summaryOperationCallsWithProfile(op, operands, states, globals, locals, policies, value2.EngineCommon)
}

func summaryOperationCallsWithProfile(
	op summaryOperation,
	operands []summaryExprRef,
	states map[string]summaryState,
	globals, locals map[string]bool,
	policies []policy2.NamePolicy,
	profile value2.EngineProfile,
) ([]SummaryCall, bool) {
	var policy policy2.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	visitor := summaryCallVisitor{states: states, globals: globals, locals: locals, policy: policy, profile: profile}
	command := key(op.command)
	if summaryDirectCallCommand(command, profile) {
		visitor.add(op.target, strings.HasPrefix(command, "TRY"), strings.Contains(command, "JUMP"))
	}
	if op.assignment.valid {
		visitor.visit(op.assignment.target)
		visitor.visit(op.assignment.value)
		return visitor.calls, visitor.unknown
	}
	if summaryDirectCallCommand(command, profile) && len(operands) > 0 {
		operands = operands[1:]
	}
	for _, expression := range operands {
		visitor.visit(expression)
	}
	return visitor.calls, visitor.unknown
}

func summaryMustOperationCalls(
	op summaryOperation,
	operands []summaryExprRef,
	function SummaryFunction,
	states map[string]summaryState,
) map[string]bool {
	visitor := summaryMustCallVisitor{
		policy: function.NamePolicy, states: states,
		parameters: summaryFunctionParameterTargets(function), refs: function.RefParameters,
		profile: function.Profile, calls: map[string]bool{},
	}
	command := key(op.command)
	if summaryDirectCallCommand(command, function.Profile) {
		visitor.add(op.target)
	}
	if op.assignment.valid {
		visitor.visit(op.assignment.target)
		visitor.visit(op.assignment.value)
		return visitor.calls
	}
	if summaryDirectCallCommand(command, function.Profile) && len(operands) > 0 {
		operands = operands[1:]
	}
	for _, expression := range operands {
		visitor.visit(expression)
	}
	return visitor.calls
}

type summaryMustCallVisitor struct {
	policy     policy2.NamePolicy
	states     map[string]summaryState
	parameters []string
	refs       []bool
	profile    value2.EngineProfile
	calls      map[string]bool
}

func (v *summaryMustCallVisitor) add(target string) {
	rawTarget := target
	target, ok := v.policy.Normalize(policy2.NameFunctions, target)
	if !ok || target == "" {
		if v.policy.Configured {
			return
		}
		target = key(rawTarget)
	}
	v.calls[target] = true
}

func (v *summaryMustCallVisitor) visit(expression summaryExprRef) {
	if !expression.valid() {
		return
	}
	node := expression.node()
	switch node.kind {
	case sourceCall:
		v.add(expression.symbol())
		for index := range int(node.count) {
			if summaryArgumentEvaluation(expression, node, index, v.parameters, v.refs, v.states, v.profile) == ArgumentMustEvaluate {
				v.visit(expression.arg(index))
			}
		}
	case sourceUnary:
		v.visit(expression.child(node.left))
	case sourceBinary:
		left := expression.child(node.left)
		v.visit(left)
		if value, known := evalCompactSourceConstant(left); known {
			if _, skipped := pksyntax.ShortCircuit(expression.symbol(), value); skipped {
				return
			}
			v.visit(expression.child(node.right))
			return
		}
		if contracts.BinaryFor(expression.symbol()).Lazy {
			return
		}
		v.visit(expression.child(node.right))
	case sourceConditional:
		condition := expression.child(node.left)
		v.visit(condition)
		value, known := evalCompactSourceConstant(condition)
		if !known || !value.Constant() {
			return
		}
		if value.Min != 0 {
			v.visit(expression.child(node.right))
		} else {
			v.visit(expression.child(node.third))
		}
	case sourceArray:
		for index := range int(node.count) {
			v.visit(expression.arg(index))
		}
	}
}

type summaryCallVisitor struct {
	policy          policy2.NamePolicy
	states          map[string]summaryState
	globals, locals map[string]bool
	seen            map[summaryCallKey]bool
	calls           []SummaryCall
	unknown         bool
	profile         value2.EngineProfile
}

func (v *summaryCallVisitor) add(target string, optional, tail bool, arity ...int) {
	rawTarget := target
	target, _ = v.policy.Normalize(policy2.NameFunctions, target)
	if target == "" && !v.policy.Configured {
		target = key(rawTarget)
	}
	if target == "" {
		v.unknown = true
		return
	}
	if _, known := v.states[target]; !known {
		contract, builtin := verifierMethodMetadata(target)
		unavailable := false
		if len(arity) != 0 {
			_, available := verifierContractForCall(target, contracts.VerifierMethodKind, v.profile, arity[0])
			unavailable = !available
		}
		if !builtin || runtimeEvaluatesSource(target, contract) || unavailable {
			v.unknown = true
		}
		return
	}
	call := summaryCallKey{target: target, optional: optional, tail: tail}
	if v.seen == nil {
		v.seen = make(map[summaryCallKey]bool)
	}
	if v.seen[call] {
		return
	}
	v.seen[call] = true
	v.calls = append(v.calls, SummaryCall{Target: target, Optional: optional, Tail: tail})
}
func (v *summaryCallVisitor) visit(expression summaryExprRef) {
	if !expression.valid() {
		return
	}
	node := expression.node()
	if node.kind == sourceCall {
		v.add(expression.symbol(), false, false, int(node.count))
		for index := range summaryCallArgumentDiscoveryCount(
			expression, node, nil, nil, v.states, v.profile,
		) {
			v.visit(expression.arg(index))
		}
		return
	}
	if node.kind == sourceArray {
		v.array(expression)
	}
	v.visit(expression.child(node.left))
	v.visit(expression.child(node.right))
	v.visit(expression.child(node.third))
	for i := range int(node.count) {
		v.visit(expression.arg(i))
	}
}
func (v *summaryCallVisitor) array(expression summaryExprRef) {
	name, _ := v.policy.Normalize(policy2.NameVariables, expression.symbol())
	if name == "" && !v.policy.Configured {
		name = key(expression.symbol())
	}
	_, system := summarySystemArray(name)
	if !v.locals[name] && !v.globals[name] && !system {
		contract, builtin := verifierMethodMetadata(name)
		if !builtin {
			v.add(name, false, false)
		} else if _, available := verifierContractForCall(name, contracts.VerifierMethodKind, v.profile, int(expression.node().count)); !available || runtimeEvaluatesSource(name, contract) {
			v.unknown = true
		}
	}
}

func summaryMutationCallSites(
	op summaryOperation,
	operands []summaryExprRef,
	states map[string]summaryState,
	globals, locals map[string]bool,
	mutation summaryMutationContext,
	mutations *[]mutation2.MutationTarget,
	policies ...policy2.NamePolicy,
) []summaryMutationCallSite {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	var sites []summaryMutationCallSite
	command := key(op.command)
	if summaryDirectCallCommand(command, mutation.function.Profile) && len(operands) > 0 {
		appendSummaryMutationCallSite(&sites, op.target, operands[1:], states, policy)
	}
	if op.assignment.valid {
		collectSummaryMutationCallSitesExecutable(op.assignment.target, states, globals, locals, mutation, &sites, mutations, policy)
		collectSummaryMutationCallSitesExecutable(op.assignment.value, states, globals, locals, mutation, &sites, mutations, policy)
		return sites
	}
	if summaryDirectCallCommand(command, mutation.function.Profile) && len(operands) > 0 {
		operands = operands[1:]
	}
	for _, expression := range operands {
		collectSummaryMutationCallSitesExecutable(expression, states, globals, locals, mutation, &sites, mutations, policy)
	}
	return sites
}

func collectSummaryMutationCallSitesExecutable(
	expression summaryExprRef,
	states map[string]summaryState,
	globals, locals map[string]bool,
	mutation summaryMutationContext,
	sites *[]summaryMutationCallSite,
	mutations *[]mutation2.MutationTarget,
	policies ...policy2.NamePolicy,
) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !expression.valid() {
		return
	}
	node := expression.node()
	name, _ := policy.Normalize(policy2.NameVariables, expression.symbol())
	if name == "" && !policy.Configured {
		name = key(expression.symbol())
	}
	if node.kind == sourceCall {
		appendSummaryBuiltinMutations(expression, name, mutation, mutations)
	}
	_, system := summarySystemArray(name)
	if node.kind == sourceCall || node.kind == sourceArray &&
		!locals[name] && !globals[name] && !system && !summaryMutationBuiltin(name) {
		actuals := make([]summaryExprRef, int(node.count))
		for index := range actuals {
			actuals[index] = expression.arg(index)
		}
		appendSummaryMutationCallSite(sites, name, actuals, states, policy)
	}
	switch node.kind {
	case sourceBinary:
		collectSummaryMutationCallSitesExecutable(expression.child(node.left), states, globals, locals, mutation, sites, mutations, policy)
		value, known := evalCompactSourceConstant(expression.child(node.left))
		if known {
			if _, skipped := pksyntax.ShortCircuit(expression.symbol(), value); skipped {
				return
			}
		}
		collectSummaryMutationCallSitesExecutable(expression.child(node.right), states, globals, locals, mutation, sites, mutations, policy)
	case sourceConditional:
		collectSummaryMutationCallSitesExecutable(expression.child(node.left), states, globals, locals, mutation, sites, mutations, policy)
		value, known := evalCompactSourceConstant(expression.child(node.left))
		switch {
		case !known || !value.Constant():
			collectSummaryMutationCallSitesExecutable(expression.child(node.right), states, globals, locals, mutation, sites, mutations, policy)
			collectSummaryMutationCallSitesExecutable(expression.child(node.third), states, globals, locals, mutation, sites, mutations, policy)
		case value.Min != 0:
			collectSummaryMutationCallSitesExecutable(expression.child(node.right), states, globals, locals, mutation, sites, mutations, policy)
		default:
			collectSummaryMutationCallSitesExecutable(expression.child(node.third), states, globals, locals, mutation, sites, mutations, policy)
		}
	case sourceUnary:
		collectSummaryMutationCallSitesExecutable(expression.child(node.left), states, globals, locals, mutation, sites, mutations, policy)
	case sourceCall:
		for index := range summaryCallArgumentDiscoveryCount(
			expression, node, nil, nil, states, value2.EngineCommon,
		) {
			collectSummaryMutationCallSitesExecutable(expression.arg(index), states, globals, locals, mutation, sites, mutations, policy)
		}
	case sourceArray:
		for index := 0; index < int(node.count); index++ {
			collectSummaryMutationCallSitesExecutable(expression.arg(index), states, globals, locals, mutation, sites, mutations, policy)
		}
	}
}

func appendSummaryBuiltinMutations(
	expression summaryExprRef,
	name string,
	context summaryMutationContext,
	out *[]mutation2.MutationTarget,
) {
	contract, modeled := verifierMethodMetadata(name)
	if !modeled || contract.Disposition != "modeled" {
		return
	}
	if summaryDynamicNamedVariableSetter(name) {
		*out = append(*out, unknownMutableMutations...)
		return
	}
	for _, index := range contract.MutationTargets {
		if index < 0 || index >= int(expression.node().count) {
			*out = append(*out, unknownMutableMutations...)
			continue
		}
		*out = context.appendClassified(*out, expression.arg(index))
	}
}

func summaryMutationBuiltin(name string) bool {
	_, builtin := verifierMethodMetadata(name)
	return builtin
}

func appendSummaryMutationCallSite(
	sites *[]summaryMutationCallSite,
	target string,
	actuals []summaryExprRef,
	states map[string]summaryState,
	policies ...policy2.NamePolicy,
) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	target = keyWithPolicy(target, policy, policy2.NameFunctions)
	if _, known := states[target]; !known {
		return
	}
	*sites = append(*sites, summaryMutationCallSite{
		target: target, actuals: actuals,
	})
}

func sameSummaryCalls(left, right map[int][]SummaryCall) bool {
	if len(left) != len(right) {
		return false
	}
	for at, calls := range left {
		other := right[at]
		if len(calls) != len(other) {
			return false
		}
		seen := make(map[summaryCallClaimKey]int, len(calls))
		for _, call := range calls {
			seen[summaryCallClaimKey{Target: call.Target, Optional: call.Optional, Tail: call.Tail}]++
		}
		for _, call := range other {
			key := summaryCallClaimKey{Target: call.Target, Optional: call.Optional, Tail: call.Tail}
			if seen[key] == 0 {
				return false
			}
			seen[key]--
		}
	}
	return true
}

type summaryCallClaimKey struct {
	Target         string
	Optional, Tail bool
}
