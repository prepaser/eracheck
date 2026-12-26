package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"sort"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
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
	reads                  *pklineage.RuntimeFactReads
	formTargets            map[int]verifiedFormBinding
	stable                 bool
	activeFacts            map[string]bool
	sources                []graph.Node
	facts                  []*runtimeLineageFactCache
	formattedIndexed       bool
	formattedTargets       map[string][]int
	formattedUnknown       []int
	formattedNeeds         map[string][]int
	mutations              map[int]pklineage.RuntimeFactMutationPreservation
	locations              map[flowir.Location]int
	characterWritesIndexed bool
	characterWrites        []int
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
	originAt              int
	originValue           flowvalue.Value
	originCached          bool
	candidateAt           int
	candidateValue        flowvalue.Value
	candidateFound        bool
	bound                 bool
	session               pklineage.RuntimeFactLineageSession
}

const maxCachedFacts = 32

func (s *runtimeLineageScratch) fact(name string) *runtimeLineageFactCache {
	for i, cached := range s.facts {
		if cached != nil && cached.name == name {
			copy(s.facts[1:i+1], s.facts[:i])
			s.facts[0] = cached
			return cached
		}
	}
	cached := &runtimeLineageFactCache{name: name}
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
		if v.lineage != nil && v.lineage.formTargets[at].proves(fact, node.Value) {
			continue
		}
		if v.provesCorrelation(at, fact, node.Value) {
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
	value, found := flowstate.LookupAbstractWriteFact(state, fact)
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
	value, found := flowstate.LookupAbstractWriteFact(state, fact)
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
	cache := v.stableFactCache(fact)
	start, found := 0, false
	if cache != nil && cache.candidateAt <= at && flowvalue.SameProofValue(cache.candidateValue, value) {
		start, found = cache.candidateAt, cache.candidateFound
	}
	found = v.scanOriginCandidates(start, at, fact, value, found)
	if cache != nil {
		cache.candidateAt, cache.candidateValue, cache.candidateFound = at, value, found
	}
	return found
}

func (v runtimeFactLineageVerifier) scanOriginCandidates(start, at int, fact string, value flowvalue.Value, earlier bool) bool {
	for index := at - 1; index >= start; index-- {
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
	return earlier
}

func (v runtimeFactLineageVerifier) ExactAssignedOriginValue(index int, fact string) (flowvalue.Value, bool) {
	ir := flowcfg.CfgNodeIR(v.nodes[index])
	if effect, found := runtimeFactEffect(v.proof, ir, fact); flowvalue.ExactOrdinaryArrayFact(fact) && found && effect.Operation == model.RuntimeEffectNamedSetVar {
		value, exact := floweval.ExactNamedSetterValue(ir.CachedOperands(), effect)
		return value, exact
	}
	if _, found := v.directAssignmentRuntimeEffect(ir, fact); !found {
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
