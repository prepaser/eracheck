package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"slices"
	"sort"
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

type runtimeFactLineageVerifier struct {
	withoutStringFacts bool
	breakSelectorGuard map[string]bool
	proof              *flowcertificate.SourceAuthorities
	nodes              []flowcfg.Node
	edges              []flowgraph.EdgeSet
	states             flowcfg.States
	initial            flowvalue.Env
	effects            map[string]flowcall.Summary
	invocations        map[flowir.Location][]flowcall.SummaryInvocation
	lineage            *runtimeLineageScratch
}

type runtimeLineageScratch struct {
	stable           bool
	activeFacts      map[string]bool
	sources          []graph.Node
	facts            []*runtimeLineageFactCache
	formattedIndexed bool
	formattedTargets map[string][]int
	formattedUnknown []int
	formattedNeeds   map[string][]int
	mutations        map[int]pklineage.RuntimeFactMutationPreservation
	locations        map[flowir.Location]int
}

type runtimeLineageFactCache struct {
	name                  string
	transitions           []pklineage.RuntimeFactTransition
	orderedIncrements     map[int]orderedIncrementCacheEntry
	needAt                int
	needCached            bool
	needActive            bool
	needOrigin            bool
	needBlocked           bool
	preservingStatements  map[int]string
	preservationAuthority *graph.CFGAuthority
	preservationDigest    string
	preservationIdentity  string
	preservationAvailable proofsource.FunctionAvailability
	session               pklineage.RuntimeFactLineageSession
}

func (s *runtimeLineageScratch) fact(name string) *runtimeLineageFactCache {
	for i, cached := range s.facts {
		if cached != nil && cached.name == name {
			copy(s.facts[1:i+1], s.facts[:i])
			s.facts[0] = cached
			return cached
		}
	}
	cached := &runtimeLineageFactCache{name: name}
	const maxCachedFacts = 32
	if len(s.facts) < maxCachedFacts {
		s.facts = append(s.facts, nil)
	}
	copy(s.facts[1:], s.facts[:len(s.facts)-1])
	s.facts[0] = cached
	return cached
}

type runtimeFactLineageFailure struct {
	fact   string
	result pklineage.RuntimeFactLineageResult
}

func (v runtimeFactLineageVerifier) VerifyExpression(at int, expression flowir.ExprRef) bool {
	verified, _ := v.VerifyExpressionWithReason(at, expression)
	return verified
}

func (v runtimeFactLineageVerifier) VerifyExpressionWithReason(
	at int,
	expression flowir.ExprRef,
) (bool, flowreport.ProofLineageSuppressionReason) {
	if v.proof == nil {
		return true, 0
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return false, flowreport.ProofLineageMissingFact
	}
	if !v.VerifyNamedVariableReads(at, expression, state) {
		return false, flowreport.ProofLineageNamedReadUnverified
	}
	return v.VerifyCertificateOrigins(at, floweval.BuildProofCertificateWithOwner(expression, state, flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(v.nodes[at]))))
}

func (v runtimeFactLineageVerifier) VerifyCertificateOrigins(
	at int,
	certificate flowcertificate.Certificate,
	excluded ...string,
) (bool, flowreport.ProofLineageSuppressionReason) {
	seen := map[string]bool{}
	for _, node := range certificate.Nodes {
		if node.Kind != flowcertificate.ProofCertificateFact || node.Provenance != flowcertificate.ProofProvenanceMutableFact ||
			!node.Present || node.Symbol == "" || seen[node.Symbol] {
			continue
		}
		seen[node.Symbol] = true
		fact := flowvalue.StateFactNameWithOwner(certificate.NamePolicy, node.Symbol, certificate.Owner)
		if len(excluded) != 0 && (fact == excluded[0] || fact == flowvalue.AbstractArrayPrefix+excluded[0]+":0") {
			continue
		}
		needsOrigin, blocked := v.NeedsOrigin(at, fact)
		if blocked {
			return false, flowreport.ProofLineageUncertainAliasEffectControl
		}
		if !needsOrigin {
			continue
		}
		origin := v.VerifyOrigin(at, fact, node.Value)
		if !origin {
			if flowstate.ClassifyFactFamily(fact) == flowstate.FactResource {
				return false, flowreport.ProofLineageResourceOriginUnverified
			}
			return false, flowreport.ProofLineageMutableOriginUnverified
		}
	}
	return true, 0
}

func (v runtimeFactLineageVerifier) VerifyRepeatHeaderExpression(at int, expression flowir.ExprRef, state flowstate.Reader) (bool, flowreport.ProofLineageSuppressionReason) {
	if v.proof == nil || at < 0 || at >= len(v.nodes) || !repeatHeaderExpressionSafe(expression, state, v.proof.NamePolicy) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl
	}
	ir := flowcfg.CfgNodeIR(v.nodes[at])
	cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	if !pklineage.CertifiesRepeatCounterReset(cfg, flowir.StatementFunctionOwner(ir), at) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl
	}
	if !v.VerifyNamedVariableReads(at, expression, state) {
		return false, flowreport.ProofLineageNamedReadUnverified
	}
	certificate := floweval.BuildProofCertificateWithOwner(expression, state, flowir.StatementFunctionOwner(ir))
	return v.VerifyCertificateOrigins(at, certificate, "COUNT")
}

func repeatHeaderExpressionSafe(expression flowir.ExprRef, state flowstate.Reader, policy pkpolicy.NamePolicy) bool {
	if !floweval.ExpressionHasStateMutation(expression.Arena, expression.ID) {
		return !floweval.ExpressionHasUnsafeCall(expression.Arena, expression.ID, state)
	}
	if expression.Arena == nil || !expression.Arena.Contains(expression.ID) {
		return false
	}
	node := expression.Arena.NodeAt(expression.ID)
	if node.Kind != model.ExprBinary || expression.Arena.SymbolValue(node.Symbol()) != "/" && expression.Arena.SymbolValue(node.Symbol()) != "%" {
		return false
	}
	left, right := expression.Arena.NodeAt(node.Left), expression.Arena.NodeAt(node.Right)
	if left.Kind != model.ExprInteger || right.Kind != model.ExprUnary || !floweval.IsIncrementOperator(expression.Arena.SymbolValue(right.Symbol())) {
		return false
	}
	target := expression.Arena.NodeAt(right.Left)
	return target.Kind == model.ExprName && !policy.Equal(pkpolicy.NameVariables, expression.Arena.SymbolValue(target.Symbol()), "COUNT")
}

func (v runtimeFactLineageVerifier) VerifyIncomingConditionWithReason(
	at int,
	expression flowir.ExprRef,
	dependencies string,
) (bool, flowreport.ProofLineageSuppressionReason) {
	verified, reason, _, _ := v.VerifyIncomingCondition(at, expression, dependencies, false)
	return verified, reason
}

func (v runtimeFactLineageVerifier) TraceIncomingConditionWithReason(
	at int,
	expression flowir.ExprRef,
	dependencies string,
) (bool, flowreport.ProofLineageSuppressionReason, map[string]pklineage.RuntimeFactLineageTrace, *runtimeFactLineageFailure) {
	return v.VerifyIncomingCondition(at, expression, dependencies, true)
}

func (v runtimeFactLineageVerifier) VerifyIncomingCondition(
	at int,
	expression flowir.ExprRef,
	dependencies string,
	recordTrace bool,
) (bool, flowreport.ProofLineageSuppressionReason, map[string]pklineage.RuntimeFactLineageTrace, *runtimeFactLineageFailure) {
	pending, valid := incomingConditionDependencies(dependencies)
	if !valid {
		if state, reached := v.states.Reader(at); reached {
			pending, valid = v.IncomingCertifiedSummaryDependencies(at, expression, dependencies, state)
		}
	}
	if !valid || len(pending) == 0 {
		return false, flowreport.ProofLineageUnsupportedDependency, nil, nil
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return false, flowreport.ProofLineageMissingFact, nil, nil
	}
	if !v.VerifyNamedVariableReads(at, expression, state) {
		return false, flowreport.ProofLineageNamedReadUnverified, nil, nil
	}
	return v.VerifyIncomingFacts(at, state, pending, recordTrace)
}

func (v runtimeFactLineageVerifier) VerifyIncomingFacts(
	at int,
	state flowstate.Reader,
	pending map[string]bool,
	recordTrace bool,
) (bool, flowreport.ProofLineageSuppressionReason, map[string]pklineage.RuntimeFactLineageTrace, *runtimeFactLineageFailure) {
	var traces map[string]pklineage.RuntimeFactLineageTrace
	facts := make([]string, 0, len(pending))
	for fact := range pending {
		facts = append(facts, fact)
	}
	sort.Strings(facts)
	for _, fact := range facts {
		if strings.HasPrefix(fact, flowvalue.BranchFunctionDependencyPrefix) {
			continue
		}
		verified, reason, trace, failure := v.VerifyIncomingFact(at, state, fact, recordTrace)
		if !verified {
			return false, reason, nil, failure
		}
		if trace.Fact == "" {
			continue
		}
		if traces == nil {
			traces = map[string]pklineage.RuntimeFactLineageTrace{}
		}
		traces[fact] = trace
	}
	return true, 0, traces, nil
}

func (v runtimeFactLineageVerifier) VerifyIncomingFact(
	at int,
	state flowstate.Reader,
	fact string,
	recordTrace bool,
) (bool, flowreport.ProofLineageSuppressionReason, pklineage.RuntimeFactLineageTrace, *runtimeFactLineageFailure) {
	if !recordTrace || flowstate.ClassifyFactFamily(fact) == flowstate.FactResource {
		verified, reason := v.VerifyIncomingFactWithReason(at, state, fact)
		return verified, reason, pklineage.RuntimeFactLineageTrace{}, nil
	}
	verified, reason, result := v.TraceIncomingFactWithReason(at, state, fact)
	if !verified && result.Failure.Kind != 0 {
		return false, reason, result.Trace, &runtimeFactLineageFailure{fact: fact, result: result}
	}
	return verified, reason, result.Trace, nil
}

func (v runtimeFactLineageVerifier) TraceIncomingFactWithReason(
	at int,
	state flowstate.Reader,
	fact string,
) (bool, flowreport.ProofLineageSuppressionReason, pklineage.RuntimeFactLineageResult) {
	if floweval.CharacterArrayIdentityFact(fact) && !v.VerifyCharacterObservation(at, fact) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl, pklineage.RuntimeFactLineageResult{}
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Tracked() {
		return false, flowreport.ProofLineageMissingFact, pklineage.RuntimeFactLineageResult{}
	}
	if trace, valid := v.FinalForCounterTraceWithEdges(at, state, fact, v.edges); valid && trace.Value == flowcertificate.KernelProofValue(value) {
		return true, 0, pklineage.RuntimeFactLineageResult{Verified: true, Trace: trace}
	}
	if !value.IsConstant() {
		if trace, valid := v.IncomingForTrace(at, state, fact); valid {
			return true, 0, pklineage.RuntimeFactLineageResult{Verified: true, Trace: trace}
		}
	}
	if !v.IncomingExactOriginCandidate(at, fact, value) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl, pklineage.RuntimeFactLineageResult{}
	}
	result := v.DiagnoseIncomingOrigin(at, fact, value)
	if !result.Verified {
		return false, flowreport.ProofLineageMutableOriginUnverified, result
	}
	return true, 0, result
}

func conditionLineageTracesMatch(
	expression flowir.ExprRef,
	state flowstate.Reader,
	traces map[string]pklineage.RuntimeFactLineageTrace,
	owners ...string,
) bool {
	if len(traces) == 0 {
		return true
	}
	pending := make(map[string]pklineage.RuntimeFactLineageTrace, len(traces))
	for fact, trace := range traces {
		pending[fact] = trace
	}
	owner := ""
	if len(owners) > 0 {
		owner = owners[0]
	}
	certificate := floweval.BuildProofCertificateWithOwner(expression, state, owner)
	for _, node := range certificate.Nodes {
		if node.Kind != flowcertificate.ProofCertificateFact || !node.Present {
			continue
		}
		fact := flowvalue.StateFactNameWithOwner(certificate.NamePolicy, node.Symbol, owner)
		trace, ok := pending[fact]
		if !ok {
			continue
		}
		if trace.Fact != fact || trace.Value != flowcertificate.KernelProofValue(node.Value) {
			return false
		}
		delete(pending, fact)
	}
	return len(pending) == 0
}

func (v runtimeFactLineageVerifier) VerifyIncomingFactWithReason(
	at int,
	state flowstate.Reader,
	fact string,
) (bool, flowreport.ProofLineageSuppressionReason) {
	if floweval.CharacterArrayIdentityFact(fact) && !v.VerifyCharacterObservation(at, fact) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Tracked() {
		return false, flowreport.ProofLineageMissingFact
	}
	if trace, valid := v.FinalForCounterTraceWithEdges(at, state, fact, v.edges); valid && trace.Value == flowcertificate.KernelProofValue(value) {
		return true, 0
	}
	if !value.IsConstant() && v.VerifyIncomingForFact(at, state, fact) {
		return true, 0
	}
	if flowstate.ClassifyFactFamily(fact) == flowstate.FactResource {
		return v.VerifyResourceOrigin(at, fact, value), flowreport.ProofLineageResourceOriginUnverified
	}
	if !v.IncomingExactOriginCandidate(at, fact, value) {
		return false, flowreport.ProofLineageUncertainAliasEffectControl
	}
	return v.VerifyIncomingOrigin(at, fact, value), flowreport.ProofLineageMutableOriginUnverified
}

func (v runtimeFactLineageVerifier) IncomingExactOriginCandidate(
	at int,
	fact string,
	value flowvalue.Value,
) bool {
	for index := at - 1; index >= 0; index-- {
		node := v.nodes[index]
		if _, ok := v.RuntimeFactSkippedOutputPreservation(index, node, fact); ok {
			continue
		}
		if node.Kind() == model.StatementFunction {
			return false
		}
		if transition, ok := v.RuntimeFactFormChoiceTransition(index, node, fact); ok &&
			lineageValueIncluded(flowcertificate.AbstractValueFromKernel(transition.Call.Value), value) {
			return true
		}
		if transition, ok := v.RuntimeFactGlobalIncrementTransition(index, node, fact); ok &&
			lineageValueIncluded(flowcertificate.AbstractValueFromKernel(transition.Call.Value), value) {
			return true
		}
		if transition, ok := v.RuntimeFactGlobalIncrementReturnTransition(index, node, fact); ok &&
			lineageValueIncluded(flowcertificate.AbstractValueFromKernel(transition.Call.Value), value) {
			return true
		}
		if node.RawStringAssignment || regularFormattedOutput(node.Command()) {
			if transition, ok := v.RuntimeFactRawFormattedCallTransition(index, node, fact); ok && transition.Call != nil &&
				lineageValueIncluded(flowcertificate.AbstractValueFromKernel(transition.Call.Value), value) {
				return true
			}
		}
		if transition, ok := v.NestedIncrementTransition(index, node, fact); ok &&
			transition.Witness.Value == flowcertificate.KernelProofValue(value) {
			return true
		}
		if flowvalue.ExactOrdinaryArrayFact(fact) {
			lineage, call := runtimeFactCallLineage(node, fact, value, v.effects, v.invocations, v.proof)
			if call && lineage == runtimeFactCallProduces {
				return true
			}
		}
		assigned, found := v.ExactAssignedOriginValue(index, fact)
		if !found && floweval.CharacterArrayIdentityFact(fact) {
			if transition, valid := v.SelectorAssignment(index, fact); valid && transition.Witness.Value == flowcertificate.KernelProofValue(value) {
				return true
			}
		}
		if found && lineageValueIncluded(assigned, value) {
			return true
		}
	}
	return false
}

func (v runtimeFactLineageVerifier) ExactAssignedOriginValue(index int, fact string) (flowvalue.Value, bool) {
	ir := flowcfg.CfgNodeIR(v.nodes[index])
	if effect, found := runtimeFactEffect(v.proof, ir, fact); flowvalue.ExactOrdinaryArrayFact(fact) && found && effect.Operation == model.RuntimeEffectNamedSetVar {
		value, exact := floweval.ExactNamedSetterValue(ir.CachedOperands(), effect)
		return value, exact
	}
	if _, found := directAssignmentRuntimeEffect(ir, fact); !found {
		return flowvalue.Value{}, false
	}
	assignment, ok := ir.CachedAssignment()
	if !ok {
		return flowvalue.Value{}, false
	}
	if assignment.Operator == "=" || assignment.Operator == "'=" {
		return floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil), true
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return flowvalue.Unknown(), true
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !previous.Tracked() {
		return flowvalue.Unknown(), true
	}
	return runtimeFactCompoundValue(assignment, previous), true
}

func (v runtimeFactLineageVerifier) VerifyNamedVariableReads(at int, expression flowir.ExprRef, state flowstate.Reader) bool {
	if v.proof == nil || expression.Arena == nil {
		return true
	}
	return v.VerifyNamedVariableReadTree(at, expression.Arena, expression.ID, state)
}

func (v runtimeFactLineageVerifier) VerifyNamedVariableReadTree(
	at int,
	arena *flowir.Arena,
	id model.ExprID,
	state flowstate.Reader,
) bool {
	if !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if runtimeNamedVariableReadCall(arena, node) && !v.VerifyNamedVariableRead(at, arena, id, node, state) {
		return false
	}
	return v.VerifyNamedVariableReadChildren(at, arena, node, state)
}

func runtimeNamedVariableReadCall(arena *flowir.Arena, node model.ExprNode) bool {
	if node.Kind != model.ExprCall {
		return false
	}
	switch flowir.Key(arena.SymbolValue(node.Symbol())) {
	case "GETVAR", "GETVARS":
		return true
	default:
		return false
	}
}

func (v runtimeFactLineageVerifier) VerifyNamedVariableReadChildren(
	at int,
	arena *flowir.Arena,
	node model.ExprNode,
	state flowstate.Reader,
) bool {
	visit := func(id model.ExprID) bool { return v.VerifyNamedVariableReadTree(at, arena, id, state) }
	switch node.Kind {
	case model.ExprUnary:
		return visit(node.Left)
	case model.ExprBinary:
		return visit(node.Left) && visit(node.Right)
	case model.ExprConditional:
		return visit(node.Left) && visit(node.Right) && visit(node.Third)
	case model.ExprCall, model.ExprArray:
		for i := range int(node.Count) {
			argument := arena.ArgumentAt(int(node.Left) + i)
			if argument == 0 && node.Kind == model.ExprCall && node.Count == 4 && i == 2 && v.proof != nil && v.proof.Profile == pkexpr.EngineEmueraEM {
				name := arena.SymbolValue(node.Symbol())
				if v.proof.NamePolicy.Equal(pkpolicy.NameFunctions, name, "XML_GET") || v.proof.NamePolicy.Equal(pkpolicy.NameFunctions, name, "XML_GET_BYNAME") {
					continue
				}
			}
			if !visit(argument) {
				return false
			}
		}
	}
	return true
}

func (v runtimeFactLineageVerifier) VerifyNamedVariableRead(at int, arena *flowir.Arena, id model.ExprID, node model.ExprNode, state flowstate.Reader) bool {
	if node.Count != 1 {
		return false
	}
	actualSource := flowir.ExpressionSourceID(arena, arena.ArgumentAt(int(node.Left)))
	actual, fact, ok := floweval.NamedVariableReadTarget(actualSource, flowstate.ReaderIdentifierPolicy(state), v.proof.SyntaxPolicy)
	if !ok {
		return false
	}
	verification := pklineage.VerifyNamedVariableRead(pklineage.NamedVariableReadClaim{
		Source: flowir.ExpressionSourceID(arena, id), Target: flowcertificate.RuntimeMutationTarget(actual),
		Declarations: v.proof.Evidence.Declarations(model.RuntimeEffect{Statement: model.StatementID(flowcfg.CfgNodeIR(v.nodes[at]).Index()), Target: actual}),
		NamePolicy:   flowstate.ReaderIdentifierPolicy(state), SyntaxPolicy: v.proof.SyntaxPolicy,
	})
	if !verification.Certified {
		return false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Tracked() || verification.String != (value.Kind == flowvalue.StringValue) {
		return false
	}
	return v.VerifyOrigin(at, fact, value)
}

func (v runtimeFactLineageVerifier) NeedsOrigin(at int, fact string) (bool, bool) {
	if v.proof != nil && v.FormattedOriginNeeded(at, fact) {
		return true, false
	}
	if floweval.CharacterArrayIdentityFact(fact) {
		return true, false
	}
	if flowstate.ClassifyFactFamily(fact) == flowstate.FactResource {
		return true, false
	}
	var cache *runtimeLineageFactCache
	if v.lineage != nil && v.lineage.stable && v.proof != nil && v.proof.CfgAuthority != nil &&
		v.proof.CfgAuthority.Valid() && v.proof.CfgAuthority.Catalog() != nil && v.proof.CfgAuthority.Catalog().HasPrivateSnapshot() &&
		!v.withoutStringFacts && len(v.breakSelectorGuard) == 0 && len(v.lineage.activeFacts) == 0 {
		cache = v.lineage.fact(fact)
		if cache.needActive {
			cache = nil
		} else {
			cache.needActive = true
			defer func() { cache.needActive = false }()
		}
	}
	boundary := -1
	var cachedOrigin, cachedBlocked bool
	if cache != nil && cache.needCached && cache.needAt <= at {
		boundary = cache.needAt
		cachedOrigin, cachedBlocked = cache.needOrigin, cache.needBlocked
	}
	finish := func(needed, blocked bool) (bool, bool) {
		if cache != nil {
			cache.needAt, cache.needCached, cache.needOrigin, cache.needBlocked = at, true, needed, blocked
		}
		return needed, blocked
	}
	blocked := false
	for index := at - 1; index >= 0 && index >= boundary; index-- {
		if _, reached := v.states.Reader(index); !reached {
			continue
		}
		node := v.nodes[index]
		if _, ok := v.RuntimeFactSkippedOutputPreservation(index, node, fact); ok {
			continue
		}
		if _, ok := v.RuntimeFactTerminalOutputPreservation(index, node, fact); ok {
			continue
		}
		if flowcfg.AbsentOptionalCallPreserves(node, v.proof) {
			continue
		}
		if _, ok := v.RuntimeFactFormChoiceTransition(index, node, fact); ok {
			return finish(true, blocked)
		}
		if _, ok := v.RuntimeFactGlobalIncrementTransition(index, node, fact); ok {
			return finish(true, blocked)
		}
		if _, ok := v.RuntimeFactSourceCallPreservation(index, node, fact); ok {
			return finish(true, blocked)
		}
		if node.RawStringAssignment || regularFormattedOutput(node.Command()) {
			if transition, ok := v.RuntimeFactRawFormattedCallTransition(index, node, fact); ok {
				if transition.Call != nil {
					return finish(true, blocked)
				}
				if transition.PreserveCall != nil {
					continue
				}
			}
		}
		if node.Command() == "PRINTL" && fact == "LINECOUNT" {
			return finish(true, blocked)
		}
		if v.MethodCommandWrites(node, fact) {
			return finish(true, blocked)
		}
		if _, ok := v.NestedIncrementTransition(index, node, fact); ok {
			return finish(true, blocked)
		}
		if v.proof != nil && nestedPrintIncrementTarget(node, fact, v.proof.NamePolicy) {
			return finish(true, blocked)
		}
		if v.proof != nil && !v.EvaluatedStatementPreserves(index, node, flowcfg.CfgNodeIR(node), fact) {
			return finish(true, true)
		}
		if lineage, call := runtimeFactCallLineage(node, fact, flowvalue.Value{}, v.effects, v.invocations, v.proof); call {
			if lineage == runtimeFactCallProduces {
				return finish(true, blocked)
			}
			blocked = blocked || lineage == runtimeFactCallRejects
			continue
		}
		if done, needed := v.DirectOriginNeed(node, fact); done {
			return finish(needed, needed && blocked)
		}
	}
	if boundary >= 0 {
		return finish(cachedOrigin, cachedOrigin && (cachedBlocked || blocked))
	}
	return finish(false, false)
}

func (v runtimeFactLineageVerifier) DirectOriginNeed(node flowcfg.Node, fact string) (bool, bool) {
	ir := flowcfg.CfgNodeIR(node)
	if v.NamedSetterPreserves(ir, fact) {
		return false, false
	}
	if runtimeFactOriginBarrier(node) || runtimeFactOpaqueMutation(node.Command()) {
		if node.Command() == "ARRAYCOPY" || node.Command() == "VARSET" {
			return true, true
		}
		return true, false
	}
	if effect, found := runtimeFactEffect(v.proof, ir, fact); found {
		return true, runtimeFactEffectEligible(ir, effect, fact)
	}
	if _, found := directAssignmentRuntimeEffect(ir, fact); found {
		return true, true
	}
	return fact == "CHARANUM" && floweval.MutatesCharacterState(node.Command()), true
}

func runtimeFactOpaqueMutation(command string) bool {
	switch command {
	case "VARSET", "SETBIT", "CLEARBIT", "INVERTBIT", "POWER", "TIMES", "ARRAYSHIFT", "ARRAYREMOVE", "ARRAYSORT", "ARRAYCOPY", "SPLIT", "STRDATA":
		return true
	}
	return false
}

func runtimeFactEffectEligible(ir flowir.Statement, effect model.RuntimeEffect, fact string) bool {
	switch effect.Operation {
	case model.RuntimeEffectDirectAssignment:
		assignment, ok := ir.CachedAssignment()
		return ok && (assignment.Operator == "=" || assignment.Operator == "'=")
	case model.RuntimeEffectNamedSetVar:
		return fact == "RESULT" || fact == runtimeFlowFactTargetFor(ir, effect.Target)
	case model.RuntimeEffectNamedVarSetEx:
		return fact == "RESULT"
	default:
		return false
	}
}

func (v runtimeFactLineageVerifier) CharacterOriginApplies(at int) bool {
	for index := at - 1; index >= 0; index-- {
		node := v.nodes[index]
		if _, call := runtimeFactCallLineage(node, "CHARANUM", flowvalue.Value{}, v.effects, v.invocations, v.proof); call {
			if runtimeFactCallPreservesFact(node, "CHARANUM", v.effects, v.invocations, v.proof) {
				continue
			}
			continue
		}
		if runtimeFactOriginBarrier(node) {
			return false
		}
		ir := flowcfg.CfgNodeIR(node)
		if effect, found := runtimeFactEffect(v.proof, ir, "CHARANUM"); found && effect.Family == model.RuntimeEffectVariable {
			return false
		}
		switch node.Command() {
		case "DELALLCHARA", "ADDCHARA", "ADDSPCHARA", "ADDVOIDCHARA", "ADDDEFCHARA", "ADDCOPYCHARA", "DELCHARA", "COPYCHARA", "SWAPCHARA", "PICKUPCHARA":
			return true
		}
	}
	return false
}

func (v runtimeFactLineageVerifier) VerifyOrigin(at int, name string, value flowvalue.Value) bool {
	if v.proof == nil {
		return true
	}
	if v.CharacterDataFactMissingSelector(at, name) {
		return false
	}
	if floweval.CharacterArrayIdentityFact(name) {
		return v.VerifyCharacterObservation(at, name) && v.VerifyIncomingOrigin(at, name, value)
	}
	if _, ok := v.CharacterDataFactDeclaration(at, name); ok {
		return v.VerifyIncomingOrigin(at, name, value)
	}
	if name == "CHARANUM" && v.CharacterOriginApplies(at) {
		return v.VerifyCharacterOrigin(at, value)
	}
	if flowstate.ClassifyFactFamily(name) == flowstate.FactResource {
		return v.VerifyResourceOrigin(at, name, value)
	}
	if state, reached := v.states.Reader(at); reached {
		if trace, ok := v.FinalForCounterTraceWithEdges(at, state, name, v.edges); ok && trace.Value == flowcertificate.KernelProofValue(value) {
			return true
		}
	}
	for index := at - 1; index >= 0; index-- {
		if _, reached := v.states.Reader(index); !reached {
			continue
		}
		switch v.VerifyOriginNode(index, v.nodes[index], name, value) {
		case runtimeOriginAccepted:
			return true
		case runtimeOriginIncoming:
			return v.VerifyIncomingOrigin(at, name, value)
		case runtimeOriginRejected:
			return false
		}
	}
	base, ok := flowvalue.AbstractLookup(v.initial, name)
	return ok && flowvalue.SameProofValue(base, value)
}

type runtimeOriginDisposition uint8

const (
	runtimeOriginContinues runtimeOriginDisposition = iota
	runtimeOriginAccepted
	runtimeOriginRejected
	runtimeOriginPrevious
	runtimeOriginIncoming
)

func (v runtimeFactLineageVerifier) VerifyOriginNode(index int, node flowcfg.Node, name string, value flowvalue.Value) runtimeOriginDisposition {
	if _, ok := v.RuntimeFactSkippedOutputPreservation(index, node, name); ok {
		return runtimeOriginIncoming
	}
	if _, ok := v.RuntimeFactTerminalOutputPreservation(index, node, name); ok {
		return runtimeOriginIncoming
	}
	if node.Command() == "SELECTCASE" || flowcfg.AbsentOptionalCallPreserves(node, v.proof) {
		return runtimeOriginIncoming
	}
	if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok && assignment.Value.Parsed {
		if rhs, parsed := assignment.Value.Node(); parsed && rhs.Kind == model.ExprName && v.proof.NamePolicy.Equal(pkpolicy.NameVariables, assignment.Value.Arena.SymbolValue(rhs.Symbol()), "RESULT") {
			if transition, valid := v.RuntimeFactLineageTransition(index, node, name); valid && transition.Witness.SourceValue != nil {
				return runtimeOriginIncoming
			}
		}
	}
	if transition, ok := v.RuntimeFactFormChoiceTransition(index, node, name); ok {
		if transition.Call.Value == flowcertificate.KernelProofValue(value) {
			return runtimeOriginIncoming
		}
		return runtimeOriginRejected
	}
	if transition, ok := v.RuntimeFactGlobalIncrementTransition(index, node, name); ok {
		if transition.Call.Value == flowcertificate.KernelProofValue(value) {
			return runtimeOriginIncoming
		}
		return runtimeOriginRejected
	}
	if transition, ok := v.RuntimeFactGlobalIncrementReturnTransition(index, node, name); ok {
		if transition.Call.Value == flowcertificate.KernelProofValue(value) {
			return runtimeOriginIncoming
		}
		return runtimeOriginRejected
	}
	if _, ok := v.RuntimeFactSourceCallPreservation(index, node, name); ok {
		return runtimeOriginIncoming
	}
	if node.RawStringAssignment || regularFormattedOutput(node.Command()) {
		if _, ok := v.RuntimeFactRawFormattedCallTransition(index, node, name); ok {
			return runtimeOriginIncoming
		}
	}
	if transition, ok := v.NestedIncrementTransition(index, node, name); ok {
		if transition.Witness.Value == flowcertificate.KernelProofValue(value) {
			return runtimeOriginIncoming
		}
		return runtimeOriginRejected
	}
	if v.proof != nil && nestedPrintIncrementTarget(node, name, v.proof.NamePolicy) {
		return runtimeOriginIncoming
	}
	if v.MethodCommandWrites(node, name) {
		if node.Command() == "SKIPDISP" {
			if transition, ok := v.RuntimeFactLineageTransition(index, node, name); ok && (transition.Witness.SourceValue != nil || transition.Witness.SourceConstant != nil) {
				return runtimeOriginIncoming
			}
		}
		if v.VerifyMethodCommandOrigin(node, name, value) {
			return runtimeOriginAccepted
		}
		return runtimeOriginRejected
	}
	if node.Command() == "PRINTL" && name == "LINECOUNT" && value.IsConstant() && value.Min == 1 && v.proof != nil {
		ir := flowcfg.CfgNodeIR(node)
		witness := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactLineCountPrint, Source: v.proof.Source(ir), Fact: name,
			Previous: pklineage.Constant(0), Value: pklineage.Constant(1), Authority: v.proof.CfgAuthority,
			FunctionOwner: flowir.StatementFunctionOwner(ir), Profile: v.proof.Profile, NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy}
		if pklineage.VerifyRuntimeFact(witness) && v.VerifyIncomingOrigin(index, name, flowvalue.Constant(0)) {
			return runtimeOriginAccepted
		}
		return runtimeOriginRejected
	}
	if node.Command() == "VARSET" && v.proof != nil {
		ir := flowcfg.CfgNodeIR(node)
		base := name
		if strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
			base, _, _ = strings.Cut(strings.TrimPrefix(name, flowvalue.AbstractArrayPrefix), ":")
		}
		if base != "" {
			effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Name: base}}
			witness := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactVarSet, Source: v.proof.Source(ir), Fact: name, Value: flowcertificate.KernelProofValue(value), Declarations: v.proof.Evidence.Declarations(effect), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy}
			if pklineage.VerifyRuntimeFact(witness) {
				return runtimeOriginAccepted
			}
		}
	}
	if !v.EvaluatedStatementPreserves(index, node, flowcfg.CfgNodeIR(node), name) {
		return runtimeOriginRejected
	}
	if lineage, call := runtimeFactCallLineage(node, name, value, v.effects, v.invocations, v.proof); call {
		switch lineage {
		case runtimeFactCallPreserves:
			return runtimeOriginContinues
		case runtimeFactCallProduces:
			return runtimeOriginAccepted
		default:
			return runtimeOriginRejected
		}
	}
	ir := flowcfg.CfgNodeIR(node)
	if v.NamedSetterPreserves(ir, name) {
		return runtimeOriginContinues
	}
	if runtimeFactOriginBarrier(node) {
		if v.FormattedOriginNeeded(index, name) {
			return runtimeOriginIncoming
		}
		if v.RuntimeFactExactJoinPreserves(index, name) {
			return runtimeOriginContinues
		}
		return runtimeOriginRejected
	}
	effect, found := runtimeFactEffect(v.proof, ir, name)
	if !found {
		effect, found = directAssignmentRuntimeEffect(ir, name)
	}
	if !found {
		return runtimeOriginContinues
	}
	previous, valid := v.RuntimeFactPreviousValue(index, ir, effect, name)
	if valid && verifyRuntimeEffectFact(v.proof, ir, effect, name, value, previous) {
		return runtimeOriginAccepted
	}
	if runtimeFactCompoundAssignment(ir, effect) {
		return runtimeOriginIncoming
	}
	return runtimeOriginRejected
}

func (v runtimeFactLineageVerifier) RuntimeFactExactJoinPreserves(index int, fact string) bool {
	if v.proof == nil || v.proof.NamePolicy.Variables != pkpolicy.NameMatchExact || index < 0 || index >= len(v.nodes) {
		return false
	}
	command := v.nodes[index].Command()
	if command != "IF" && command != "ELSEIF" && command != "ELSE" && command != "ENDIF" {
		return false
	}
	if command == "ENDIF" {
		depth := 1
		start := -1
		for current := index - 1; current >= 0; current-- {
			switch v.nodes[current].Command() {
			case "ENDIF":
				depth++
			case "IF":
				depth--
				if depth == 0 {
					start = current
				}
			}
			if start >= 0 {
				break
			}
		}
		if start < 0 {
			return false
		}
		for current := start + 1; current < index; current++ {
			node := v.nodes[current]
			ir := flowcfg.CfgNodeIR(node)
			if _, found := runtimeFactEffect(v.proof, ir, fact); found {
				return false
			}
			if _, found := directAssignmentRuntimeEffect(ir, fact); found {
				return false
			}
			calls := ir.MetadataEvaluatedCallNames()
			if (floweval.IsCallLike(node.Statement(), calls) && !namedVariableReadsOnly(calls)) || runtimeFactOpaqueMutation(node.Command()) {
				return false
			}
		}
	}
	calls := flowcfg.CfgNodeIR(v.nodes[index]).MetadataEvaluatedCallNames()
	return !floweval.IsCallLike(v.nodes[index].Statement(), calls) || namedVariableReadsOnly(calls)
}

func runtimeFactCompoundAssignment(ir flowir.Statement, effect model.RuntimeEffect) bool {
	if effect.Operation != model.RuntimeEffectDirectAssignment {
		return false
	}
	assignment, ok := ir.CachedAssignment()
	return ok && assignment.Operator != "=" && assignment.Operator != "'="
}

func (v runtimeFactLineageVerifier) RuntimeFactPreviousValue(
	index int,
	ir flowir.Statement,
	effect model.RuntimeEffect,
	name string,
) (flowvalue.Value, bool) {
	if effect.Operation != model.RuntimeEffectDirectAssignment {
		return flowvalue.Unknown(), true
	}
	assignment, ok := ir.CachedAssignment()
	if ok && (assignment.Operator == "=" || assignment.Operator == "'=") {
		return flowvalue.Unknown(), true
	}
	if !ok {
		increment, _ := ir.CachedIncrement()
		if !increment.Parsed {
			return flowvalue.Unknown(), false
		}
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return flowvalue.Unknown(), false
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(name))
	if !found || !previous.Tracked() {
		return previous, false
	}
	return previous, v.VerifyOrigin(index, name, previous)
}

func (v runtimeFactLineageVerifier) VerifyIncomingOrigin(at int, name string, value flowvalue.Value) bool {
	witness, ok := v.RuntimeFactLineageWitness(at, name, value)
	if !ok {
		return false
	}
	if v.lineage == nil || v.withoutStringFacts || len(v.breakSelectorGuard) != 0 {
		return pklineage.VerifyRuntimeFactLineage(witness)
	}
	return v.lineage.fact(name).session.Verify(witness)
}

func (v runtimeFactLineageVerifier) DiagnoseIncomingOrigin(
	at int,
	name string,
	value flowvalue.Value,
) pklineage.RuntimeFactLineageResult {
	witness, ok := v.RuntimeFactLineageWitness(at, name, value)
	if !ok {
		return pklineage.RuntimeFactLineageResult{}
	}
	return pklineage.DiagnoseRuntimeFactLineage(witness)
}

func (v runtimeFactLineageVerifier) RuntimeFactLineageWitness(
	at int,
	name string,
	value flowvalue.Value,
) (pklineage.RuntimeFactLineageWitness, bool) {
	if v.proof == nil || at < 0 || at >= len(v.nodes) || !value.Tracked() {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	if v.lineage == nil {
		v.lineage = &runtimeLineageScratch{}
	}
	if v.lineage.activeFacts == nil {
		v.lineage.activeFacts = make(map[string]bool)
	}
	if v.lineage.activeFacts[name] {
		return pklineage.RuntimeFactLineageWitness{}, false
	}
	v.lineage.activeFacts[name] = true
	defer delete(v.lineage.activeFacts, name)
	cfg := graph.CFGCertificate{
		Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[at])),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
	}
	transitions := v.RuntimeFactLineageTransitions(name)
	if name == "CHARANUM" {
		transitions = v.CharacterDataCountTransitions(transitions)
	}
	declaration, characterDataFact := v.CharacterDataFactDeclaration(at, name)
	var countTemplate *pklineage.RuntimeFactLineageWitness
	if flowir.Key(name) == "CHARANUM" || strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
		if characterDataFact {
			countTemplate = v.CharacterDataCountTemplate(cfg)
		}
		transitions = v.CharacterDataWritePreservations(at, name, cfg, transitions, countTemplate)
	}
	if characterDataFact {
		return v.CharacterDataElementLineageWitness(at, name, value, declaration, cfg, transitions, countTemplate)
	}
	return pklineage.RuntimeFactLineageWitness{
		CFG: cfg, Node: at, Fact: name, Value: flowcertificate.KernelProofValue(value), Transitions: transitions,
	}, true
}

func runtimeFactLineageNodes(nodes []flowcfg.Node) []graph.Node {
	result := make([]graph.Node, len(nodes))
	for index, node := range nodes {
		result[index].Source = node.Text()
	}
	return result
}

func (v runtimeFactLineageVerifier) SourceNodes() []graph.Node {
	if v.lineage == nil {
		return runtimeFactLineageNodes(v.nodes)
	}
	if v.lineage.sources == nil {
		v.lineage.sources = runtimeFactLineageNodes(v.nodes)
	}
	return v.lineage.sources
}

func (v runtimeFactLineageVerifier) RuntimeFactLineageTransitions(name string) []pklineage.RuntimeFactTransition {
	cacheable := v.lineage != nil && !v.withoutStringFacts && len(v.breakSelectorGuard) == 0 &&
		name != "CHARANUM" && !strings.HasPrefix(name, flowvalue.AbstractArrayPrefix)
	if cacheable {
		if cached := v.lineage.fact(name); cached.transitions != nil {
			return cached.transitions
		}
	}
	result := make([]pklineage.RuntimeFactTransition, 0, len(v.nodes))
	for index, node := range v.nodes {
		if transition, ok := v.RuntimeFactLineageTransition(index, node, name); ok {
			result = append(result, transition)
		}
	}
	if cacheable {
		v.lineage.fact(name).transitions = result
	}
	return result
}

func (v runtimeFactLineageVerifier) RuntimeFactLineageTransition(
	index int,
	node flowcfg.Node,
	name string,
) (pklineage.RuntimeFactTransition, bool) {
	if transition, ok := v.RuntimeFactSkippedOutputPreservation(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactTerminalOutputPreservation(index, node, name); ok {
		return transition, true
	}
	if v.proof != nil && node.Command() == "SKIPDISP" && name == "RESULT" {
		ir := flowcfg.CfgNodeIR(node)
		value, ok := flowir.EvalOperandConst(ir.CachedExpression(), nil)
		var input *pklineage.RuntimeFactLineageWitness
		var constant *proofsource.ConstDeclarationAuthority
		owner := flowir.StatementFunctionOwner(ir)
		if !ok {
			operand := ir.CachedExpression()
			if expression, parsed := operand.Node(); parsed && expression.Kind == model.ExprName {
				source := flowir.StateName(v.proof.NamePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(expression.Symbol()))
				state, reached := v.states.Reader(index)
				if reached && source != "RESULT" {
					if previous, present := state.LookupFact(flowstate.NewFactKey(source)); present && previous.IsConstant() {
						catalog := v.proof.DeclarationCatalog()
						proof, valid := catalog.IssueConstDeclaration(owner, source, flowcertificate.KernelProofValue(previous))
						if !valid {
							proof, valid = catalog.IssueConstDeclaration("", source, flowcertificate.KernelProofValue(previous))
						}
						if valid {
							value, ok, constant = previous.Min, true, &proof
						} else if proof, valid := v.RuntimeFactLineageWitness(index, source, previous); valid {
							value, ok, input = previous.Min, true, &proof
						}
					}
				}
			}
		}
		if ok {
			witness := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactMethodResult, Source: v.proof.Source(ir), Fact: name,
				Value: pklineage.Constant(flowir.BoolInt(value != 0)), NamePolicy: v.proof.NamePolicy,
				SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, SourceValue: input, SourceConstant: constant,
				ConstantValue: pklineage.Constant(value), Authority: v.proof.CfgAuthority,
				FunctionOwner: owner, FunctionIdentity: flowir.StatementFunctionIdentity(ir)}
			return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
		}
	}
	if v.proof != nil && name != "RESULT" {
		ir := flowcfg.CfgNodeIR(node)
		assignment, assigned := ir.CachedAssignment()
		if assigned && assignment.Operator == "=" && assignment.Value.Parsed {
			rhs, parsed := assignment.Value.Node()
			effect, written := directAssignmentRuntimeEffect(ir, name)
			state, reached := v.states.Reader(index)
			if parsed && rhs.Kind == model.ExprName && written && reached && v.proof.NamePolicy.Equal(pkpolicy.NameVariables, assignment.Value.Arena.SymbolValue(rhs.Symbol()), "RESULT") {
				value, present := state.LookupFact(flowstate.NewFactKey("RESULT"))
				if present && value.IsConstant() {
					input, verified := v.RuntimeFactLineageWitness(index, "RESULT", value)
					witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, value, flowvalue.Unknown())
					if verified && ok {
						witness.SourceValue = &input
						return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
					}
				}
			}
		}
	}
	if flowcfg.AbsentOptionalCallPreserves(node, v.proof) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		witness.AbsentOptionalCall = true
		if form := node.AbsentFormCall; form != nil {
			witness.AbsentOptionalFormTarget = form.Target
			witness.AbsentOptionalFormProof = form.Proof
			witness.AbsentOptionalShapes = form.Shapes
		} else {
			witness.AbsentOptionalShapes, _ = flowcfg.OptionalCallShapes(node, v.proof)
		}
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if transition, ok := v.RuntimeFactFormChoiceTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactGlobalIncrementTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactGlobalIncrementReturnTransition(index, node, name); ok {
		return transition, true
	}
	if transition, ok := v.RuntimeFactSourceCallPreservation(index, node, name); ok {
		return transition, true
	}
	if node.RawStringAssignment || regularFormattedOutput(node.Command()) {
		if transition, ok := v.RuntimeFactRawFormattedCallTransition(index, node, name); ok {
			return transition, true
		}
	}
	if transition, ok := v.NestedIncrementTransition(index, node, name); ok {
		return transition, true
	}
	if v.proof != nil && nestedPrintIncrementTarget(node, name, v.proof.NamePolicy) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if transition, ok := v.CharacterDataElementAssignmentTransition(index, name); ok {
		return transition, true
	}
	if transition, ok := v.SelectorAssignment(index, name); ok {
		return transition, true
	}
	if len(v.invocations[node.Location()]) > 1 && !runtimeFactBuiltinCall(node) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if lineage, call := runtimeFactCallLineage(node, name, flowvalue.Value{}, v.effects, v.invocations, v.proof); call {
		return v.RuntimeFactCallLineageTransition(index, node, name, lineage)
	}
	ir := flowcfg.CfgNodeIR(node)
	effect, found := runtimeFactEffect(v.proof, ir, name)
	if !found {
		effect, found = directAssignmentRuntimeEffect(ir, name)
	}
	if !found {
		return v.RuntimeFactUnrelatedTransition(index, node, ir, name)
	}
	return v.RuntimeFactEffectTransition(index, ir, name, effect)
}

func (v runtimeFactLineageVerifier) RuntimeFactSkippedOutputPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || !flowir.PrintValueCommand(node.Command()) {
		return pklineage.RuntimeFactTransition{}, false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	foundTarget := false
	for _, operand := range operands {
		expression, ok := operand.Node()
		if !ok || expression.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operand.Arena.SymbolValue(expression.Symbol())) {
			continue
		}
		target := operand.Arena.NodeAt(expression.Left)
		if target.Kind == model.ExprName && v.proof.NamePolicy.Equal(pkpolicy.NameVariables, operand.Arena.SymbolValue(target.Symbol()), fact) {
			foundTarget = true
			break
		}
	}
	if !foundTarget {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
	found := false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, fact) {
			found = true
			break
		}
	}
	if !found {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact},
		})...)
	}
	cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	if !pklineage.VerifyRuntimeStatementPreservationWithCFG(witness, cfg).Certified {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactTerminalOutputPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || !flowir.PrintValueCommand(node.Command()) && !regularFormattedOutput(node.Command()) {
		return pklineage.RuntimeFactTransition{}, false
	}
	text := node.Operands()
	if !strings.ContainsAny(text, "/%") || !strings.Contains(text, "++") && !strings.Contains(text, "--") {
		return pklineage.RuntimeFactTransition{}, false
	}
	operands := append([]flowir.OperandIR(nil), flowcfg.CfgNodeEvaluatedOperands(node, false)...)
	if regularFormattedOutput(node.Command()) {
		fragments := floweval.FormattedExpressionEffectSources(flowcfg.CfgNodeIR(node).Statement().Operands)
		if len(fragments) != 2 {
			return pklineage.RuntimeFactTransition{}, false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = v.proof.NamePolicy
		operands = []flowir.OperandIR{flowir.NewOperandIRIn(arena, fragments[0]), flowir.NewOperandIRIn(arena, fragments[1])}
	}
	if len(operands) != 2 || !operands[0].Parsed || !operands[1].Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	first, parsed := operands[0].Node()
	if parsed && first.Kind == model.ExprCall {
		fragments := floweval.FormattedExpressionEffectSources(operands[0].Source())
		if len(fragments) != 1 {
			return pklineage.RuntimeFactTransition{}, false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = v.proof.NamePolicy
		operands[0] = flowir.NewOperandIRIn(arena, fragments[0])
		first, parsed = operands[0].Node()
	}
	if !parsed || first.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operands[0].Arena.SymbolValue(first.Symbol())) {
		return pklineage.RuntimeFactTransition{}, false
	}
	target := operands[0].Arena.NodeAt(first.Left)
	if target.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, operands[0].Arena.SymbolValue(target.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	root, ok := operands[1].Node()
	if !ok || root.Kind != model.ExprBinary || operands[1].Arena.SymbolValue(root.Symbol()) != "/" && operands[1].Arena.SymbolValue(root.Symbol()) != "%" {
		return pklineage.RuntimeFactTransition{}, false
	}
	divisor := operands[1].Arena.NodeAt(root.Right)
	if divisor.Kind != model.ExprName {
		return pklineage.RuntimeFactTransition{}, false
	}
	name := flowir.StateName(v.proof.NamePolicy, pkpolicy.NameVariables, operands[1].Arena.SymbolValue(divisor.Symbol()))
	if name == fact {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(name))
	if !found || !value.IsConstant() || value.Min != 0 {
		return pklineage.RuntimeFactTransition{}, false
	}
	input, ok := v.RuntimeFactLineageWitness(index, name, value)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness := v.RuntimeFactStatementPreserveTransition(index, node, flowcfg.CfgNodeIR(node), fact)
	foundDeclaration := false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, fact) {
			foundDeclaration = true
			break
		}
	}
	if !foundDeclaration {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact},
		})...)
	}
	foundDeclaration = false
	for _, declaration := range witness.Declarations {
		if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, name) {
			foundDeclaration = true
			break
		}
	}
	if !foundDeclaration {
		witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{
			Statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: name},
		})...)
	}
	witness.TerminalOutputDivisor = &input
	return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactSourceCallPreservation(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	if !flowir.IsStaticCall(node.Command()) && len(resolved[0].Actuals) != 0 {
		return pklineage.RuntimeFactTransition{}, false
	}
	summary, ok := v.effects[resolved[0].Target]
	if !ok || !runtimeFactPreservationArity(summary, resolved[0]) {
		return pklineage.RuntimeFactTransition{}, false
	}
	if assignment, assigned := flowcfg.CfgNodeIR(node).CachedAssignment(); assigned {
		target := assignment.Target.Name()
		if target == "" || runtimeFactPostTargetsOverlap(fact, target) {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	witness, ok := v.RuntimeFactCallPreserveTransition(node, fact)
	if !ok || witness.Site.Optional || witness.Site.Tail {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness.Site.BindProfile()
	if !pklineage.VerifyRuntimeFactCallPreservation(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactGlobalIncrementReturnTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !ir.NamePolicy().Equal(pkpolicy.NameVariables, assignment.Target.Name(), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	invocation := runtimeFactInvocationForNode(node, resolved[0])
	summary, ok := v.effects[invocation.Target]
	if !ok || len(summary.Globals) != 1 || !flowcertificate.RuntimeFactCertifiedSummary(summary) || summary.Capability == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	var global string
	for name := range summary.Globals {
		global = name
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, known := flowstate.LookupAbstractWriteFact(state, global)
	if !known || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	value, ok := pklineage.GlobalIncrementCallReturn(site, summary.Capability, summary.SourceRevision, global, flowcertificate.KernelProofValue(previous))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	var transitions []pklineage.RuntimeFactTransition
	for i := 0; i < index; i++ {
		if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], global); found {
			transitions = append(transitions, transition)
		}
	}
	input := &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: global, Value: flowcertificate.KernelProofValue(previous), Transitions: transitions}
	witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalIncrementResult, Capability: summary.Capability, Input: input}
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactGlobalIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, known := flowstate.LookupAbstractWriteFact(state, fact)
	if !known || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	var invocation flowcall.SummaryInvocation
	if node.RawStringAssignment {
		target, ok := flowcertificate.RawFormattedCallTarget(ir)
		if ok {
			invocation.Target = target
		} else {
			if target, conditional := flowcertificate.ConditionalRawFormattedCallTarget(ir); conditional {
				invocation.Target = target
			} else {
				resolved := v.invocations[node.Location()]
				if len(resolved) != 1 {
					return pklineage.RuntimeFactTransition{}, false
				}
				invocation = runtimeFactInvocationForNode(node, resolved[0])
			}
		}
	} else {
		resolved := v.invocations[node.Location()]
		if len(resolved) != 1 {
			return pklineage.RuntimeFactTransition{}, false
		}
		invocation = runtimeFactInvocationForNode(node, resolved[0])
	}
	summary, ok := v.effects[invocation.Target]
	if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) || summary.Capability == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	before := flowcertificate.KernelProofValue(previous)
	value, ok := pklineage.GlobalIncrementCallPost(site, summary.Capability, summary.SourceRevision, fact, before)
	if !ok && summary.Globals[fact] {
		if assignment, found := ir.CachedAssignment(); found && assignment.Value.Parsed {
			if call, found := assignment.Value.Node(); found && call.Kind == model.ExprCall && call.Count == 1 {
				arena := assignment.Value.Arena
				arg := arena.ArgumentAt(int(call.Left))
				if arena.Contains(arg) {
					mutation := arena.NodeAt(arg)
					if mutation.Kind == model.ExprUnary && arena.Contains(mutation.Left) && arena.NodeAt(mutation.Left).Kind == model.ExprName {
						name := arena.SymbolValue(arena.NodeAt(mutation.Left).Symbol())
						if shape, found := v.proof.CertificateVariableShape(flowir.StatementFunctionOwner(ir), name); found {
							if value, valid := pklineage.GlobalIncrementCallPostMutating(site, summary.Capability, summary.SourceRevision, fact, before, shape); valid {
								witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Previous: before,
									Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalMutatingIncrement, Capability: summary.Capability, ActualShape: shape}
								return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
							}
						}
					}
				}
			}
		}
	}
	var conditional *pklineage.RuntimeFactLineageWitness
	if !ok {
		if !summary.Globals[fact] {
			return pklineage.RuntimeFactTransition{}, false
		}
		predicate, _, valid := pklineage.ConditionalFormattedCall(site)
		if !valid {
			return pklineage.RuntimeFactTransition{}, false
		}
		condition, found := state.LookupFact(flowstate.NewFactKey(predicate))
		if !found || !condition.IsConstant() {
			return pklineage.RuntimeFactTransition{}, false
		}
		cfg := graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		}
		var transitions []pklineage.RuntimeFactTransition
		for i := 0; i < index; i++ {
			if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], predicate); found {
				transitions = append(transitions, transition)
			}
		}
		conditional = &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: predicate, Value: flowcertificate.KernelProofValue(condition), Transitions: transitions}
		value, ok = pklineage.GlobalIncrementCallPostConditional(site, summary.Capability, summary.SourceRevision, fact, before, conditional)
	}
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Previous: before,
		Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalIncrement, Capability: summary.Capability, Conditional: conditional}
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactRawFormattedCallTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	target, ok := flowcertificate.RawFormattedCallTarget(ir)
	if !ok {
		target, ok = flowcertificate.ConditionalRawFormattedCallTarget(ir)
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	if _, reached := v.states.Reader(index); !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	invocation := flowcall.SummaryInvocation{Target: target}
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	site.BindProfile()
	predicate, nonzero, conditional := pklineage.ConditionalFormattedCall(site)
	if !conditional && !application.VerifyCallSite(site) {
		return pklineage.RuntimeFactTransition{}, false
	}
	var conditionWitness *pklineage.RuntimeFactLineageWitness
	if conditional {
		state, _ := v.states.Reader(index)
		condition, known := state.LookupFact(flowstate.NewFactKey(predicate))
		if !known || !condition.IsConstant() {
			return pklineage.RuntimeFactTransition{}, false
		}
		cfg := graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		}
		var transitions []pklineage.RuntimeFactTransition
		for i := range index {
			if transition, found := v.RuntimeFactLineageTransition(i, v.nodes[i], predicate); found {
				transitions = append(transitions, transition)
			}
		}
		conditionWitness = &pklineage.RuntimeFactLineageWitness{CFG: cfg, Node: index, Fact: predicate, Value: flowcertificate.KernelProofValue(condition), Transitions: transitions}
		if (condition.Min != 0) != nonzero {
			witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Conditional: conditionWitness}
			if pklineage.VerifyRuntimeFactCallPreservation(witness) {
				return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
			}
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	summary, found := v.effects[target]
	if !found || !flowcertificate.RuntimeFactCertifiedSummary(summary) {
		return pklineage.RuntimeFactTransition{}, false
	}
	if post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact); ok && post.global &&
		runtimeFactCallPostExclusive(summary, invocation, fact, post) {
		witness := pklineage.RuntimeFactCallWitness{
			Site: site, Fact: fact, Value: flowcertificate.KernelProofValue(post.value),
			Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobal, Conditional: conditionWitness,
		}
		for _, token := range summary.PostTokens {
			if token.CertifiesGlobal(target, fact, witness.Value) {
				witness.Post = token
				if pklineage.VerifyRuntimeFactCall(witness) {
					return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
				}
			}
		}
	}
	witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision}
	if pklineage.VerifyRuntimeFactCallPreservation(witness) {
		return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, true
	}
	return pklineage.RuntimeFactTransition{}, false
}
func nestedPrintIncrementTarget(node flowcfg.Node, fact string, policy pkpolicy.NamePolicy) bool {
	if !flowir.PrintValueCommand(node.Command()) {
		return false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed || operands[0].Arena == nil {
		return false
	}
	arena := operands[0].Arena
	if !arena.Contains(operands[0].Expression) {
		return false
	}
	call := arena.NodeAt(operands[0].Expression)
	if call.Kind != model.ExprCall || call.Count != 1 || !policy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(call.Symbol()), "ABS") {
		return false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	if len(args) != 1 || !arena.Contains(args[0]) {
		return false
	}
	argument := arena.NodeAt(args[0])
	if argument.Kind != model.ExprUnary || !floweval.IsIncrementOperator(arena.SymbolValue(argument.Symbol())) {
		return false
	}
	if !arena.Contains(argument.Left) {
		return false
	}
	target := arena.NodeAt(argument.Left)
	return target.Kind == model.ExprName && policy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), fact)
}

func (v runtimeFactLineageVerifier) RuntimeFactCallLineageTransition(
	index int,
	node flowcfg.Node,
	name string,
	lineage runtimeFactCallDisposition,
) (pklineage.RuntimeFactTransition, bool) {
	if lineage == runtimeFactCallPreserves {
		witness, ok := v.RuntimeFactCallPreserveTransition(node, name)
		return pklineage.RuntimeFactTransition{Node: index, PreserveCall: &witness}, ok
	}
	if lineage != runtimeFactCallProduces {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness, ok := v.RuntimeFactCallTransition(node, name)
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, ok
}

func (v runtimeFactLineageVerifier) RuntimeFactEffectTransition(
	index int,
	ir flowir.Statement,
	name string,
	effect model.RuntimeEffect,
) (pklineage.RuntimeFactTransition, bool) {
	if effect.Operation == model.RuntimeEffectNamedSetVar {
		if !flowvalue.ExactOrdinaryArrayFact(name) {
			return pklineage.RuntimeFactTransition{}, false
		}
		value, exact := floweval.ExactNamedSetterValue(ir.CachedOperands(), effect)
		if !exact || !value.Tracked() {
			return pklineage.RuntimeFactTransition{}, false
		}
		witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, value, flowvalue.Unknown())
		if !ok {
			return pklineage.RuntimeFactTransition{}, false
		}
		return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
	}
	if effect.Operation != model.RuntimeEffectDirectAssignment {
		return pklineage.RuntimeFactTransition{}, false
	}
	value, previous, ok := v.RuntimeFactTransitionValue(index, ir)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	witness, ok := runtimeEffectFactWitness(v.proof, ir, effect, name, value, previous)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactMutationPreserveTransition(
	ir flowir.Statement,
	fact string,
) (pklineage.RuntimeFactMutationPreserveWitness, bool) {
	if v.proof == nil {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	scalar := flowstate.ClassifyFactFamily(fact) == flowstate.FactScalar && !strings.HasPrefix(fact, "$")
	if !scalar && !flowvalue.ExactOrdinaryArrayFact(fact) {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	if v.CharacterDataFactAtStatement(ir, fact) {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	target := model.ActualOperand{}
	if assignment, ok := ir.CachedAssignment(); ok {
		target = floweval.ClassifyActual(assignment.Target)
	} else if increment, _ := ir.CachedIncrement(); increment.Parsed {
		target = floweval.ClassifyActual(increment)
	} else {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	if target.Kind == model.ActualName {
		target.Exact = true
	}
	canonical := runtimeFlowFactTargetFor(ir, target)
	if canonical == "" || canonical == fact {
		return pklineage.RuntimeFactMutationPreserveWitness{}, false
	}
	effect := model.RuntimeEffect{
		Statement: model.StatementID(ir.Index()), Family: model.RuntimeEffectVariable,
		Operation: model.RuntimeEffectDirectAssignment, Status: model.RuntimeEffectCertified, Target: target,
	}
	return pklineage.RuntimeFactMutationPreserveWitness{
		Source: v.proof.Source(ir), Fact: fact, Target: flowcertificate.RuntimeMutationTarget(target),
		Declarations: v.proof.Evidence.Declarations(effect), NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
	}, true
}

func (v runtimeFactLineageVerifier) RuntimeFactCallPreserveTransition(
	node flowcfg.Node,
	fact string,
) (pklineage.RuntimeFactCallPreserveWitness, bool) {
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	invocation := resolved[0]
	summary, ok := v.effects[invocation.Target]
	if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallPreserveWitness{}, false
	}
	witness := pklineage.RuntimeFactCallPreserveWitness{
		Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision,
	}
	return witness, true
}

func (v runtimeFactLineageVerifier) RuntimeFactCallTransition(
	node flowcfg.Node,
	fact string,
) (pklineage.RuntimeFactCallWitness, bool) {
	resolved := v.invocations[node.Location()]
	if len(resolved) != 1 {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	invocation := runtimeFactInvocationForNode(node, resolved[0])
	summary, ok := v.effects[invocation.Target]
	if ok {
		if witness, certified := v.runtimeStaticPrivatePost(node, invocation, summary, fact); certified {
			return witness, true
		}
		if witness, certified := runtimeFactGlobalFormalPost(node, invocation, summary, fact, flowvalue.Value{}); certified {
			return witness, true
		}
	}
	resourceCertified := runtimeFactResourceCallCertified(node, invocation, summary, fact)
	if !ok || !runtimeFactCertifiedCall(node, invocation, summary) && !resourceCertified {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact)
	if !ok || !runtimeFactCallPostExclusive(summary, invocation, fact, post) {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	site, ok := v.RuntimeFactBoundCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	witness := pklineage.RuntimeFactCallWitness{
		Site: site, Fact: fact, Value: flowcertificate.KernelProofValue(post.value), Revision: summary.SourceRevision,
		Parameter: post.ref, Suffix: post.suffix,
	}
	if invocation.Optional {
		if !runtimeFactOptionalPostStateAuthenticated(node, invocation, summary) {
			return pklineage.RuntimeFactCallWitness{}, false
		}
		witness.OptionalPresence = &pklineage.OptionalCallPresenceWitness{
			Target: invocation.Target, Capability: summary.Capability, Revision: summary.SourceRevision,
		}
	}
	for _, token := range summary.PostTokens {
		switch {
		case post.global && token.CertifiesGlobal(invocation.Target, fact, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostGlobal
		case post.refElement && token.CertifiesRefElement(invocation.Target, post.ref, post.suffix, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostRefElement
		case post.ref >= 0 && token.CertifiesRef(invocation.Target, post.ref, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostRef
		case post.resource && token.CertifiesResource(invocation.Target, fact, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostResource
		case fact == "CHARANUM" && token.CertifiesCharacterCount(invocation.Target, witness.Value):
			witness.PostKind = pklineage.RuntimeFactCallPostCharacterCount
		default:
			continue
		}
		witness.Post = token
		return witness, true
	}
	return pklineage.RuntimeFactCallWitness{}, false
}

func runtimeFactResourceCallCertified(
	node flowcfg.Node,
	invocation flowcall.SummaryInvocation,
	summary flowcall.Summary,
	fact string,
) bool {
	post, ok := runtimeFactCertifiedCallPost(summary, invocation, fact)
	return ok && post.resource && (!invocation.Optional || runtimeFactOptionalPostStateAuthenticated(node, invocation, summary)) &&
		runtimeFactCallPostExclusive(summary, invocation, fact, post)
}

func (v runtimeFactLineageVerifier) RuntimeFactTransitionValue(
	index int,
	ir flowir.Statement,
) (flowvalue.Value, flowvalue.Value, bool) {
	if assignment, ok := ir.CachedAssignment(); ok {
		if assignment.Operator == "=" || assignment.Operator == "'=" {
			value := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
			return value, flowvalue.Unknown(), value.Tracked()
		}
		previous, ok := v.RuntimeFactTransitionPrevious(index, ir)
		if !ok {
			return flowvalue.Unknown(), previous, false
		}
		value := runtimeFactCompoundValue(assignment, previous)
		return value, previous, value.Tracked()
	}
	_, delta := ir.CachedIncrement()
	if delta == 0 {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	previous, ok := v.RuntimeFactTransitionPrevious(index, ir)
	if !ok {
		return flowvalue.Unknown(), previous, false
	}
	value := floweval.EvalAbstractBinary("+", previous, flowvalue.Constant(delta))
	return value, previous, value.Tracked()
}

func (v runtimeFactLineageVerifier) RuntimeFactTransitionPrevious(index int, ir flowir.Statement) (flowvalue.Value, bool) {
	state, reached := v.states.Reader(index)
	if !reached {
		return flowvalue.Unknown(), false
	}
	target := ""
	if assignment, ok := ir.CachedAssignment(); ok {
		actual := floweval.ClassifyActual(assignment.Target)
		if actual.Kind == model.ActualName {
			actual.Exact = true
		}
		target = runtimeFlowFactTargetFor(ir, actual)
	} else if increment, _ := ir.CachedIncrement(); increment.Parsed {
		actual := floweval.ClassifyActual(increment)
		if actual.Kind == model.ActualName {
			actual.Exact = true
		}
		target = runtimeFlowFactTargetFor(ir, actual)
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(target))
	return previous, found && previous.Tracked()
}

func runtimeFactCompoundValue(assignment flowir.AssignmentIR, previous flowvalue.Value) flowvalue.Value {
	if len(assignment.Operator) < 2 || assignment.Operator[len(assignment.Operator)-1] != '=' {
		return flowvalue.Unknown()
	}
	right := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, nil)
	if !right.Tracked() {
		return flowvalue.Unknown()
	}
	return floweval.EvalAbstractBinary(assignment.Operator[:len(assignment.Operator)-1], previous, right)
}

func (v runtimeFactLineageVerifier) NamedSetterPreserves(ir flowir.Statement, fact string) bool {
	if v.proof == nil {
		return false
	}
	statement := model.StatementID(ir.Index())
	for current, effect := range v.proof.Effects {
		if current.Statement != statement || current.Family != model.RuntimeEffectNamedVariable ||
			effect.Status != model.RuntimeEffectCertified || effect.Operation != model.RuntimeEffectNamedSetVar {
			continue
		}
		target := runtimeFlowFactTargetFor(ir, effect.Target)
		return target != "" && target != fact
	}
	return false
}

func runtimeFactOriginBarrier(node flowcfg.Node) bool {
	st := node.Statement()
	calls := flowcfg.CfgNodeIR(node).MetadataEvaluatedCallNames()
	if abstractProofBoundary(st) || floweval.IsCallLike(st, calls) && !namedVariableReadsOnly(calls) {
		return true
	}
	switch node.Command() {
	case "FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "GOTO", "JUMP", "RETURN", "RETURNF":
		return true
	}
	return false
}

func namedVariableReadsOnly(calls []string) bool {
	if len(calls) == 0 {
		return false
	}
	for _, call := range calls {
		if name := flowir.Key(call); name != "GETVAR" && name != "GETVARS" {
			return false
		}
	}
	return true
}

type runtimeFactCallDisposition uint8

const (
	runtimeFactCallRejects runtimeFactCallDisposition = iota
	runtimeFactCallPreserves
	runtimeFactCallProduces
)

type runtimeFactCallPost struct {
	value         flowvalue.Value
	global        bool
	globalElement bool
	resource      bool
	ref           int
	refElement    bool
	suffix        string
}

func runtimeFactCallLineage(
	node flowcfg.Node,
	fact string,
	value flowvalue.Value,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	authorities ...*flowcertificate.SourceAuthorities,
) (runtimeFactCallDisposition, bool) {
	if !floweval.IsCallLike(node.Statement(), flowcfg.CfgNodeIR(node).MetadataEvaluatedCallNames()) {
		return runtimeFactCallRejects, false
	}
	if !flowir.IsStaticCall(node.Command()) && !flowir.IsFormCall(node.Command()) {
		if _, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); !ok {
			return runtimeFactCallRejects, false
		}
	}
	if runtimeFactBuiltinCall(node) {
		return runtimeFactCallRejects, false
	}
	resolved := invocations[node.Location()]
	if len(resolved) == 0 {
		return runtimeFactCallRejects, true
	}
	if len(resolved) > 1 {
		for _, invocation := range resolved {
			summary, ok := effects[invocation.Target]
			if !ok || invocation.Target == "" || invocation.Tail ||
				invocation.Optional && !invocation.DefinitelyPresent ||
				!runtimeFactPreservationArity(summary, invocation) ||
				!runtimeFactPreservationSummarySafe(summary) {
				return runtimeFactCallRejects, true
			}
		}
		return runtimeFactCallPreserves, true
	}
	resolved[0] = flowcertificate.NormalizeInvocationWithOwner(resolved[0], flowcfg.CfgNodeIR(node).NamePolicy(), flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(node)))
	if resolved[0].Target == "" {
		return runtimeFactCallRejects, false
	}
	if resolved[0].Tail ||
		resolved[0].Optional && !resolved[0].DefinitelyPresent {
		return runtimeFactCallRejects, true
	}
	summary, ok := effects[resolved[0].Target]
	if !ok {
		return runtimeFactCallRejects, true
	}
	if !runtimeFactPreservationArity(summary, resolved[0]) {
		return runtimeFactCallRejects, true
	}
	if resolved[0].Optional && !runtimeFactOptionalPostStateAuthenticated(node, resolved[0], summary) {
		return runtimeFactCallRejects, true
	}
	if runtimeStaticPrivateCandidate(node, resolved[0], summary, fact) {
		return runtimeFactCallProduces, true
	}
	if _, certified := runtimeFactGlobalFormalPost(node, resolved[0], summary, fact, value); certified {
		return runtimeFactCallProduces, true
	}
	post, found := runtimeFactCertifiedCallPost(summary, resolved[0], fact)
	if found && (flowcertificate.RuntimeFactCertifiedSummary(summary) || post.resource) {
		if !runtimeFactAuthenticatedCallSite(node, resolved[0]) ||
			!runtimeFactCallPostExclusive(summary, resolved[0], fact, post) ||
			value.Tracked() && !flowvalue.SameProofValue(post.value, value) {
			return runtimeFactCallRejects, true
		}
		return runtimeFactCallProduces, true
	}
	if runtimeFactCallPreservationAuthenticated(node, resolved[0], summary, fact, authorities...) {
		return runtimeFactCallPreserves, true
	}
	return runtimeFactCallRejects, true
}

// Multi-call preservation requires an empty certified mutation footprint.
func runtimeFactPreservationSummarySafe(summary flowcall.Summary) bool {
	if !summary.PreservationToken.Valid() || summary.Effects != 0 ||
		summary.UnknownEffects != 0 || summary.UnknownWrites != 0 ||
		flowcertificate.SummaryHasQualifiedLocalWrite(summary) {
		return false
	}
	for _, written := range summary.Globals {
		if written {
			return false
		}
	}
	for _, written := range summary.GlobalElements {
		if written {
			return false
		}
	}
	for _, written := range summary.RefWhole {
		if written {
			return false
		}
	}
	for _, written := range summary.RefElements {
		for _, element := range written {
			if element {
				return false
			}
		}
	}
	return true
}

func runtimeFactBuiltinCall(node flowcfg.Node) bool {
	if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok {
		if expression, parsed := assignment.Value.Node(); parsed && expression.Kind == model.ExprCall {
			name := flowir.FunctionReferenceName(assignment.Value.Arena.ArenaPolicy(), assignment.Value.Arena.SymbolValue(expression.Symbol()))
			spec, ok := flowir.LookupBuiltinSpec(name)
			return ok && spec.Kind != 0
		}
	}
	if calls := flowcfg.CfgNodeIR(node).MetadataEvaluatedCallNames(); len(calls) != 0 {
		policy := flowcfg.CfgNodeIR(node).NamePolicy()
		for _, call := range calls {
			name := flowir.FunctionReferenceName(policy, call)
			spec, ok := flowir.LookupBuiltinSpec(name)
			if !ok || spec.Kind == 0 {
				return false
			}
		}
		return true
	}
	return false
}

func runtimeFactPreservationArity(summary flowcall.Summary, invocation flowcall.SummaryInvocation) bool {
	if !floweval.SummaryCallArityFlow(summary, len(invocation.Actuals)) {
		return false
	}
	total := summary.ParameterCount
	if total == 0 {
		total = len(summary.ReturnParams)
	}
	return len(invocation.Actuals) >= total ||
		(len(summary.RefParams) == 0 && summary.BranchReturn.Name() == "")
}

func runtimeFactCallPreservationAuthenticated(
	node flowcfg.Node,
	invocation flowcall.SummaryInvocation,
	summary flowcall.Summary,
	fact string,
	authorities ...*flowcertificate.SourceAuthorities,
) bool {
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return false
	}
	witness := pklineage.RuntimeFactCallPreserveWitness{Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision}
	if len(authorities) != 0 && authorities[0] != nil && authorities[0].CfgAuthority != nil {
		witness.Site.Authority = authorities[0].CfgAuthority
		witness.Site.Profile = authorities[0].Profile
		witness.Site.BindProfile()
	}
	if pklineage.VerifyRuntimeFactCallPreservation(witness) {
		return true
	}
	// This is a preliminary classification; the transition is verified again with source authority.
	names, known := flowir.StaticPrivateNames(flowcfg.CfgNodeIR(node))
	if !known || site.FunctionOwner != "" {
		return false
	}
	base := strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix)
	base, _, _ = strings.Cut(base, ":")
	for _, name := range names {
		if name == base {
			return false
		}
	}
	witness.Site.FunctionIdentity = ""
	return pklineage.VerifyRuntimeFactCallPreservation(witness)
}

func (v runtimeFactLineageVerifier) RuntimeFactBoundCallSiteWitness(
	ir flowir.Statement,
	command string,
	invocation flowcall.SummaryInvocation,
	syntax ...pkpolicy.SyntaxPolicy,
) (application.CallSiteWitness, bool) {
	witness, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, command, invocation, syntax...)
	if !ok {
		return application.CallSiteWitness{}, false
	}
	if v.proof != nil {
		witness.Authority = v.proof.CfgAuthority
		witness.Profile = v.proof.Profile
	}
	return witness, true
}

func runtimeFactCertifiedCall(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary) bool {
	return flowcertificate.RuntimeFactCertifiedSummary(summary) &&
		(!invocation.Optional || runtimeFactOptionalPostStateAuthenticated(node, invocation, summary)) &&
		runtimeFactAuthenticatedCallSite(node, invocation)
}

func runtimeFactCallPreservesFact(
	node flowcfg.Node,
	fact string,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	authorities ...*flowcertificate.SourceAuthorities,
) bool {
	lineage, call := runtimeFactCallLineage(node, fact, flowvalue.Value{}, effects, invocations, authorities...)
	return call && lineage == runtimeFactCallPreserves
}

func runtimeFactCertifiedCallPost(
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	fact string,
) (runtimeFactCallPost, bool) {
	count := flowcall.SummaryCharacterCountValue(summary)
	if fact == "CHARANUM" && summary.Certified&flowcall.SummaryCertifiedCharacterCount != 0 &&
		count.IsConstant() && count.Min >= 0 {
		return runtimeFactCallPost{value: count, ref: -1}, true
	}
	if value, ok := summary.ResourceValues[fact]; ok && summary.Certified&flowcall.SummaryCertifiedResourcePost != 0 &&
		summary.CertifiedPost.Resource(fact) && value.Tracked() {
		return runtimeFactCallPost{value: value, resource: true, ref: -1}, true
	}
	var posts []runtimeFactCallPost
	for target, value := range summary.GlobalValues {
		if (summary.Globals[target] || summary.GlobalElements[target]) &&
			summary.CertifiedPost.Global(target) && value.Tracked() && runtimeFactPostTargetsOverlap(fact, target) {
			posts = append(posts, runtimeFactCallPost{
				value: value, global: true, globalElement: summary.GlobalElements[target], ref: -1,
			})
		}
	}
	for index := range summary.RefParams {
		actual, ok := invocation.Actual(index)
		if !ok {
			continue
		}
		posts = appendRuntimeFactReferencePosts(posts, summary, actual, index, fact)
	}
	if len(posts) != 1 {
		return runtimeFactCallPost{}, false
	}
	return posts[0], true
}

func appendRuntimeFactReferencePosts(
	posts []runtimeFactCallPost,
	summary flowcall.Summary,
	actual model.ActualOperand,
	index int,
	fact string,
) []runtimeFactCallPost {
	whole := summary.RefWhole[index] || len(summary.RefElements[index]) == 0
	switch actual.Kind {
	case model.ActualName, model.ActualWholeArray:
		return appendRuntimeFactWholeReferencePosts(
			posts, summary, actual.Name, flowvalue.AbstractArrayPrefix+actual.Name, index, fact, whole,
		)
	case model.ActualElement:
		if !actual.Exact {
			return posts
		}
		return appendRuntimeFactWholeReferencePosts(
			posts, summary, actual.Name, flowvalue.AbstractArrayPrefix+actual.Name, index, fact, whole,
		)
	}
	return posts
}

func appendRuntimeFactWholeReferencePosts(
	posts []runtimeFactCallPost,
	summary flowcall.Summary,
	target, elementPrefix string,
	index int,
	fact string,
	whole bool,
) []runtimeFactCallPost {
	if value, ok := summary.RefValues[index]; ok && whole {
		posts = appendRuntimeFactPost(posts, target, fact, value, summary.CertifiedPost.Ref(index), index)
	}
	for suffix, value := range summary.RefElementValues[index] {
		posts = appendRuntimeFactElementPost(
			posts, elementPrefix+suffix, fact, value,
			summary.CertifiedPost.RefElement(index, suffix), index, suffix,
		)
	}
	return posts
}

func appendRuntimeFactPost(
	posts []runtimeFactCallPost,
	target, fact string,
	value flowvalue.Value,
	certified bool,
	index int,
) []runtimeFactCallPost {
	if runtimeFactPostTargetsOverlap(fact, target) && certified && value.Tracked() {
		return append(posts, runtimeFactCallPost{value: value, ref: index})
	}
	return posts
}

func appendRuntimeFactElementPost(
	posts []runtimeFactCallPost,
	target, fact string,
	value flowvalue.Value,
	certified bool,
	index int,
	suffix string,
) []runtimeFactCallPost {
	if runtimeFactPostTargetsOverlap(fact, target) && certified && value.Tracked() {
		return append(posts, runtimeFactCallPost{
			value: value, ref: index, refElement: true, suffix: suffix,
		})
	}
	return posts
}

func runtimeFactCallPostExclusive(
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	fact string,
	post runtimeFactCallPost,
) bool {
	if runtimeFactCertifiedCharacterPost(summary, fact, post) {
		return summary.UnknownWrites == 0
	}
	if post.resource {
		return summary.UnknownWrites&flowcall.UnknownWriteEngine == 0 &&
			summary.Certified&flowcall.SummaryCertifiedResourcePost != 0 && summary.CertifiedPost.Resource(fact)
	}
	if summary.UnknownWrites != 0 || runtimeFactCallEffectOverlap(summary, fact) {
		return false
	}
	if !runtimeFactCallPostGlobalExclusive(summary, fact, post) {
		return false
	}
	return runtimeFactCallPostReferencesExclusive(summary, invocation, fact, post)
}

func runtimeFactCertifiedCharacterPost(summary flowcall.Summary, fact string, post runtimeFactCallPost) bool {
	return fact == "CHARANUM" && summary.Certified&flowcall.SummaryCertifiedCharacterCount != 0 &&
		flowcall.SummaryCharacterCountValue(summary).IsConstant() && post.ref == -1
}

func runtimeFactCallPostGlobalExclusive(summary flowcall.Summary, fact string, post runtimeFactCallPost) bool {
	if post.global {
		if post.globalElement {
			for target := range summary.GlobalElements {
				if runtimeFactPostTargetsOverlap(fact, target) {
					return true
				}
			}
			return false
		}
		return summary.Globals[fact] && !summary.GlobalElements[fact]
	}
	return !runtimeFactGlobalCallOverlap(summary, fact)
}

func runtimeFactCallPostReferencesExclusive(
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	fact string,
	post runtimeFactCallPost,
) bool {
	for index := range summary.RefParams {
		actual, ok := invocation.Actual(index)
		if !ok {
			return false
		}
		overlaps, exact := runtimeFactReferenceCallOverlap(summary, actual, index, fact)
		if !exact || overlaps && (post.global || post.ref != index) {
			return false
		}
	}
	return true
}

func runtimeFactCallEffectOverlap(summary flowcall.Summary, fact string) bool {
	effects := summary.Effects | summary.UnknownEffects
	switch flowstate.ClassifyFactFamily(fact) {
	case flowstate.FactCharacter:
		return effects&contracts.EffectCharacter != 0
	case flowstate.FactEngine:
		return effects&contracts.EffectEngine != 0
	case flowstate.FactResource:
		return effects&contracts.EffectResources != 0
	default:
		return false
	}
}

func runtimeFactGlobalCallOverlap(summary flowcall.Summary, fact string) bool {
	for name := range summary.Globals {
		if runtimeFactAliasTargetsOverlap(fact, name) {
			return true
		}
	}
	for name := range summary.GlobalElements {
		if runtimeFactAliasTargetsOverlap(fact, name) {
			return true
		}
	}
	return false
}

func runtimeFactReferenceCallOverlap(
	summary flowcall.Summary,
	actual model.ActualOperand,
	index int,
	fact string,
) (bool, bool) {
	whole := summary.RefWhole[index] || len(summary.RefElements[index]) == 0
	switch actual.Kind {
	case model.ActualName, model.ActualWholeArray:
		return runtimeFactWholeReferenceOverlap(summary, actual.Name, index, fact, whole), true
	case model.ActualElement:
		if !actual.Exact {
			return false, false
		}
		return runtimeFactWholeReferenceOverlap(summary, actual.Name, index, fact, whole), true
	default:
		return false, false
	}
}

func runtimeFactWholeReferenceOverlap(summary flowcall.Summary, name string, index int, fact string, whole bool) bool {
	if whole && runtimeFactAliasTargetsOverlap(fact, name) {
		return true
	}
	for suffix := range summary.RefElements[index] {
		if runtimeFactAliasTargetsOverlap(fact, flowvalue.AbstractArrayPrefix+name+suffix) {
			return true
		}
	}
	return false
}

func runtimeFactAliasTargetsOverlap(fact, target string) bool {
	return storage.FactsMayOverlap(fact, target)
}

func runtimeFactPostTargetsOverlap(fact, target string) bool {
	if fact == target {
		return true
	}
	factBase, factArray := floweval.RuntimeFactArrayBase(fact)
	targetBase, targetArray := floweval.RuntimeFactArrayBase(target)
	switch {
	case factArray && !targetArray:
		return factBase == target && fact == flowvalue.AbstractArrayPrefix+target+":0"
	case !factArray && targetArray:
		return targetBase == fact && target == flowvalue.AbstractArrayPrefix+fact+":0"
	case factArray && targetArray:
		return characterFactAliasTargetsOverlap(fact, target)
	default:
		return false
	}
}

func characterFactAliasTargetsOverlap(fact, target string) bool {
	factBase, factSuffix, factOK := floweval.SplitArrayFactTarget(fact)
	targetBase, targetSuffix, targetOK := floweval.SplitArrayFactTarget(target)
	if !factOK || !targetOK || factBase != targetBase {
		return false
	}
	rank, character := pkexpr.RuntimeCharacterVariableRank(factBase)
	if !character {
		return false
	}
	parse := func(suffix string) ([]int, bool) {
		parts := strings.Split(strings.TrimPrefix(suffix, ":"), ":")
		values := make([]int, len(parts))
		for index, part := range parts {
			value, err := strconv.Atoi(part)
			if err != nil || value < 0 || strconv.Itoa(value) != part {
				return nil, false
			}
			values[index] = value
		}
		return values, true
	}
	factCoordinates, factOK := parse(factSuffix)
	targetCoordinates, targetOK := parse(targetSuffix)
	if !factOK || !targetOK {
		return false
	}
	if len(factCoordinates) == rank && len(targetCoordinates) == rank+1 {
		return slices.Equal(factCoordinates, targetCoordinates[1:])
	}
	return len(targetCoordinates) == rank && len(factCoordinates) == rank+1 &&
		slices.Equal(targetCoordinates, factCoordinates[1:])
}

func runtimeFactEffect(context *flowcertificate.SourceAuthorities, ir flowir.Statement, fact string) (model.RuntimeEffect, bool) {
	statement := model.StatementID(ir.Index())
	for _, current := range context.StatementEffects(statement) {
		if current.Family != model.RuntimeEffectVariable && current.Family != model.RuntimeEffectNamedVariable {
			continue
		}
		effect := context.Effects[current]
		if runtimeFlowFactTargetFor(ir, effect.Target) == fact || fact == "RESULT" && current.Family == model.RuntimeEffectNamedVariable {
			return effect, true
		}
	}
	return model.RuntimeEffect{}, false
}

func runtimeFlowFactTargetFor(ir flowir.Statement, target model.ActualOperand) string {
	return flowvalue.StateFactNameWithOwner(ir.NamePolicy(), flowcertificate.RuntimeFlowFactTarget(target), flowir.StatementFunctionOwner(ir))
}

func directAssignmentRuntimeEffect(ir flowir.Statement, fact string) (model.RuntimeEffect, bool) {
	assignment, ok := ir.CachedAssignment()
	target := model.ActualOperand{}
	if ok {
		target = floweval.ClassifyActual(assignment.Target)
	} else {
		increment, _ := ir.CachedIncrement()
		if !increment.Parsed {
			return model.RuntimeEffect{}, false
		}
		target = floweval.ClassifyActual(increment)
	}
	if target.Kind == model.ActualName {
		target.Exact = true
	}
	if runtimeFlowFactTargetFor(ir, target) != fact {
		return model.RuntimeEffect{}, false
	}
	return model.RuntimeEffect{
		Statement: model.StatementID(ir.Index()), Family: model.RuntimeEffectVariable,
		Operation: model.RuntimeEffectDirectAssignment, Status: model.RuntimeEffectCertified, Target: target,
	}, true
}

func verifyRuntimeEffectFact(context *flowcertificate.SourceAuthorities, ir flowir.Statement, effect model.RuntimeEffect, fact string, value, previous flowvalue.Value) bool {
	witness, ok := runtimeEffectFactWitness(context, ir, effect, fact, value, previous)
	return ok && pklineage.VerifyRuntimeFact(witness)
}

func runtimeEffectFactWitness(
	context *flowcertificate.SourceAuthorities,
	ir flowir.Statement,
	effect model.RuntimeEffect,
	fact string,
	value, previous flowvalue.Value,
) (pklineage.RuntimeFactWitness, bool) {
	if context == nil || effect.Status != model.RuntimeEffectCertified || !value.Tracked() {
		return pklineage.RuntimeFactWitness{}, false
	}
	source := context.Source(ir)
	target := flowcertificate.RuntimeMutationTarget(effect.Target)
	owner, policy := flowir.StatementFunctionOwner(ir), ir.NamePolicy()
	identity := ""
	base, _, _ := strings.Cut(target, ":")
	qualified := flowir.IsQualifiedLocalName(base)
	local, qualifier, _ := flowir.SplitQualifiedLocalName(base)
	remote := qualified && !policy.Equal(pkpolicy.NameFunctions, qualifier, owner)
	remoteNumeric := remote && effect.Operation == model.RuntimeEffectDirectAssignment &&
		(policy.Equal(pkpolicy.NameVariables, local, "LOCAL") || policy.Equal(pkpolicy.NameVariables, local, "ARG"))
	if qualified && (flowir.ScopedVariableNameWithOwner(policy, base, owner) != base || remoteNumeric) {
		identity = flowir.StatementFunctionIdentity(ir)
	}
	witnessOwner := ""
	if identity != "" {
		witnessOwner = owner
	}
	witness := pklineage.RuntimeFactWitness{
		Source: source, Fact: fact, Value: flowcertificate.KernelProofValue(value), Target: target,
		FunctionIdentity: identity, FunctionOwner: witnessOwner, NamePolicy: policy, SyntaxPolicy: context.SyntaxPolicy,
		Previous: flowcertificate.KernelProofValue(previous), Declarations: context.Evidence.Declarations(effect),
	}
	if remoteNumeric {
		slot, ok := context.CertificateSystemSlotProof(owner, base, model.StatementID(ir.Index()))
		if !ok {
			return pklineage.RuntimeFactWitness{}, false
		}
		witness.SystemSlot, witness.Authority, witness.Profile = &slot, context.CfgAuthority, context.Profile
	}
	switch effect.Operation {
	case model.RuntimeEffectDirectAssignment:
		witness.Kind = pklineage.RuntimeFactDirectAssignment
	case model.RuntimeEffectNamedSetVar, model.RuntimeEffectNamedVarSetEx:
		witness.MutationKind, _ = flowcertificate.RuntimeMutationKind(effect.Operation)
		if fact == "RESULT" {
			witness.Kind = pklineage.RuntimeFactNamedResult
		} else {
			witness.Kind = pklineage.RuntimeFactNamedMutation
		}
	default:
		return pklineage.RuntimeFactWitness{}, false
	}
	return witness, true
}

func (v runtimeFactLineageVerifier) NestedIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if transition, ok := v.RuntimeFactOrderedIncrementTransition(index, node, fact); ok {
		return transition, true
	}
	if transition, ok := v.FormattedStringOutputIncrementTransition(index, node, fact); ok {
		return transition, true
	}
	if transition, ok := v.assignmentIndexIncrementTransition(index, node, fact); ok {
		return transition, true
	}
	if transition, ok := v.FormattedIncrementTransition(index, node, fact); ok {
		return transition, true
	}
	if v.proof == nil || v.proof.CfgAuthority == nil || v.proof.FunctionShadowAuthority == nil ||
		flowstate.ClassifyFactFamily(fact) != flowstate.FactScalar || strings.ContainsAny(fact, ":@$") {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	var expression flowir.OperandIR
	method := "TOSTR"
	if ok {
		if assignment.Operator != "'=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
			return pklineage.RuntimeFactTransition{}, false
		}
		expression = assignment.Value
	} else {
		if node.Command() == "WHILE" || node.Command() == "LOOP" {
			expression = ir.CachedExpression()
			method = ""
		} else if flowir.PrintValueCommand(node.Command()) {
			operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
			if len(operands) != 1 || !operands[0].Parsed {
				return pklineage.RuntimeFactTransition{}, false
			}
			expression, method = operands[0], "ABS"
			if root, parsed := expression.Node(); parsed && root.Kind == model.ExprUnary {
				method = ""
			}
		} else {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	if !expression.Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	arena := expression.Arena
	call := arena.NodeAt(expression.Expression)
	argument := call
	if method != "" {
		if call.Kind != model.ExprCall || call.Count != 1 ||
			!v.proof.NamePolicy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(call.Symbol()), method) {
			return pklineage.RuntimeFactTransition{}, false
		}
		argument = arena.NodeAt(arena.ArgumentAt(int(call.Left)))
	}
	if argument.Kind != model.ExprUnary {
		return pklineage.RuntimeFactTransition{}, false
	}
	delta := 0
	switch arena.SymbolValue(argument.Symbol()) {
	case "++", "++post":
		delta = 1
	case "--", "--post":
		delta = -1
	default:
		return pklineage.RuntimeFactTransition{}, false
	}
	target := arena.NodeAt(argument.Left)
	if target.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	next, valid := flowir.AddChecked(previous.Min, delta)
	if !valid {
		return pklineage.RuntimeFactTransition{}, false
	}
	statement := pklineage.RuntimeStatementPreservationWitness{
		Source: v.proof.Source(ir), Fact: fact, NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		Profile: v.proof.Profile, Authority: v.proof.CfgAuthority, FunctionShadowAuthority: v.proof.FunctionShadowAuthority,
	}
	effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact}}
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	if ok {
		actual := floweval.ClassifyActual(assignment.Target)
		if actual.Kind != model.ActualName || actual.Name == "" || v.proof.NamePolicy.Equal(pkpolicy.NameVariables, actual.Name, fact) {
			return pklineage.RuntimeFactTransition{}, false
		}
		effect.Target = actual
		statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	}
	var sourceCFG *pklineage.CFGCertificate
	if flowir.PrintValueCommand(node.Command()) {
		cfg := pklineage.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
			SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
		sourceCFG = &cfg
	}
	witness := pklineage.RuntimeFactWitness{
		Kind: pklineage.RuntimeFactNestedIncrement, Source: statement.Source, Fact: fact, Target: fact,
		Previous: flowcertificate.KernelProofValue(previous), Value: flowcertificate.KernelProofValue(flowvalue.Constant(next)),
		FunctionIdentity: flowir.StatementFunctionIdentity(ir), FunctionOwner: flowir.StatementFunctionOwner(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		NestedIncrement: &pklineage.RuntimeNestedIncrementWitness{Statement: statement, SourceCFG: sourceCFG, SourceNode: index},
	}
	if !pklineage.VerifyRuntimeFact(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
}

func regularFormattedOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintForm
}
