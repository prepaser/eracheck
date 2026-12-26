package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
	"strconv"
	"strings"
)

type RuntimeFactTraceID uint32

type RuntimeFactTraceKind uint8

const (
	RuntimeFactTraceJoin RuntimeFactTraceKind = iota + 1
	RuntimeFactTracePreserve
	RuntimeFactTracePreserveCall
	RuntimeFactTracePreserveMutation
	RuntimeFactTracePreserveStatement
	RuntimeFactTraceAssignment
	RuntimeFactTraceCompound
	RuntimeFactTraceIncrement
	RuntimeFactTraceNamedMutation
	RuntimeFactTraceCallPost
	RuntimeFactTraceForRange
)

type RuntimeFactTraceNode struct {
	CFGNode     int
	Kind        RuntimeFactTraceKind
	Value       Value
	Previous    Value
	FirstParent uint32
	ParentCount uint32
}

type RuntimeFactLineageTrace struct {
	Fact         string
	Value        Value
	Root         RuntimeFactTraceID
	Nodes        []RuntimeFactTraceNode
	Parents      []RuntimeFactTraceID
	RefinedEdges []RuntimeFactEdgeRefinement
}

type RuntimeFactEdgeRefinement struct {
	From   int
	To     int
	Source string
	Fact   string
	Value  Value
}

type RuntimeFactLineageFailureKind uint8

const (
	RuntimeFactLineageInvalidClaim RuntimeFactLineageFailureKind = iota + 1
	RuntimeFactLineageInvalidTransition
	RuntimeFactLineageInvalidCFG
	RuntimeFactLineageUnreachable
	RuntimeFactLineageCycle
	RuntimeFactLineageMissingPredecessor
	RuntimeFactLineageMissingTransition
	RuntimeFactLineageSourceMismatch
	RuntimeFactLineageValueMismatch
	RuntimeFactLineageCallUnverified
	RuntimeFactLineageMutationConflict
	RuntimeFactLineageAssignmentUnverified
	RuntimeFactLineageJoinMismatch
	RuntimeFactLineageUnsupportedOpcode
	RuntimeFactLineageMutationTargetUnknown
	RuntimeFactLineageEffectOverlap
	RuntimeFactLineageEvaluatedCallUnverified
	RuntimeFactLineageContractUnverified
)

type RuntimeFactLineageFailure struct {
	Kind     RuntimeFactLineageFailureKind
	CFGNode  int
	Expected Value
	Actual   Value
	Frontier []RuntimeFactTraceID
	Command  string
	Target   string
	Effect   string
}

type RuntimeFactLineageResult struct {
	Verified bool
	Trace    RuntimeFactLineageTrace
	Failure  RuntimeFactLineageFailure
}

func RuntimeFactLineageFailureName(kind RuntimeFactLineageFailureKind) string {
	switch kind {
	case RuntimeFactLineageInvalidClaim:
		return "invalid-claim"
	case RuntimeFactLineageInvalidTransition:
		return "invalid-transition"
	case RuntimeFactLineageInvalidCFG:
		return "invalid-cfg"
	case RuntimeFactLineageUnreachable:
		return "unreachable"
	case RuntimeFactLineageCycle:
		return "cycle"
	case RuntimeFactLineageMissingPredecessor:
		return "missing-predecessor"
	case RuntimeFactLineageMissingTransition:
		return "missing-transition"
	case RuntimeFactLineageSourceMismatch:
		return "source-mismatch"
	case RuntimeFactLineageValueMismatch:
		return "value-mismatch"
	case RuntimeFactLineageCallUnverified:
		return "call-unverified"
	case RuntimeFactLineageMutationConflict:
		return "mutation-conflict"
	case RuntimeFactLineageAssignmentUnverified:
		return "assignment-unverified"
	case RuntimeFactLineageJoinMismatch:
		return "join-mismatch"
	case RuntimeFactLineageUnsupportedOpcode:
		return "unsupported-opcode"
	case RuntimeFactLineageMutationTargetUnknown:
		return "mutation-target-unknown"
	case RuntimeFactLineageEffectOverlap:
		return "effect-overlap"
	case RuntimeFactLineageEvaluatedCallUnverified:
		return "evaluated-call-unverified"
	case RuntimeFactLineageContractUnverified:
		return "contract-unverified"
	default:
		return "unknown"
	}
}

func (t RuntimeFactLineageTrace) Node(id RuntimeFactTraceID) (RuntimeFactTraceNode, bool) {
	if id == 0 || int(id) > len(t.Nodes) {
		return RuntimeFactTraceNode{}, false
	}
	return t.Nodes[id-1], true
}

func (t RuntimeFactLineageTrace) ParentIDs(node RuntimeFactTraceNode) []RuntimeFactTraceID {
	start, end := int(node.FirstParent), int(node.FirstParent+node.ParentCount)
	if start < 0 || end < start || end > len(t.Parents) {
		return nil
	}
	return t.Parents[start:end]
}

type RuntimeFactLineageWitness struct {
	CFG         CFGCertificate
	Node        int
	Fact        string
	Value       Value
	Transitions []RuntimeFactTransition
}

type RuntimeFactTransition struct {
	Node                      int
	Preserve                  bool
	Witness                   RuntimeFactWitness
	Call                      *RuntimeFactCallWitness
	PreserveCall              *RuntimeFactCallPreserveWitness
	PreserveMutation          *RuntimeFactMutationPreserveWitness
	PreserveStatement         *RuntimeStatementPreservationWitness
	CharacterDataPreservation *RuntimeCharacterArrayWritePreservationWitness
}

type RuntimeFactMutationPreserveWitness struct {
	Source          string
	Fact            string
	Target          string
	Declarations    []MutationDeclaration
	NamePolicy      NamePolicy
	SyntaxPolicy    SyntaxPolicy
	Write           *RuntimeFactWitness
	CharacterTarget *RuntimeFactLineageWitness
}

// VerifyRuntimeFactLineage proves a mutable fact at a CFG node from source
// statements alone. It intentionally rebuilds a conservative CFG and accepts
// neither caller supplied edges nor call summaries.
func VerifyRuntimeFactLineage(w RuntimeFactLineageWitness) bool {
	return verifyRuntimeFactLineage(w, false, nil).Verified
}

func TraceRuntimeFactLineage(w RuntimeFactLineageWitness) (RuntimeFactLineageTrace, bool) {
	result := DiagnoseRuntimeFactLineage(w)
	return result.Trace, result.Verified
}

func DiagnoseRuntimeFactLineage(w RuntimeFactLineageWitness) RuntimeFactLineageResult {
	return verifyRuntimeFactLineage(w, true, nil)
}

func verifyRuntimeFactLineage(w RuntimeFactLineageWitness, recordTrace bool, session *RuntimeFactLineageSession) RuntimeFactLineageResult {
	verifier, failure := prepareRuntimeFactLineage(w)
	if failure.Kind != 0 {
		return RuntimeFactLineageResult{Failure: failure}
	}
	return verifier.verify(w, recordTrace, session)
}

func prepareRuntimeFactLineage(w RuntimeFactLineageWitness) (runtimeFactLineageVerifier, RuntimeFactLineageFailure) {
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.CFG.NamePolicy)
	if (w.CFG.Authority != nil && !runtimeCFGSourceMatches(w.CFG)) || w.Node < 0 || w.Node >= len(w.CFG.Nodes) || !w.Value.Tracked() || fact == "" {
		return runtimeFactLineageVerifier{}, RuntimeFactLineageFailure{Kind: RuntimeFactLineageInvalidClaim, CFGNode: w.Node, Expected: w.Value}
	}
	transitions, invalidNode, ok := runtimeFactTransitions(w, w.CFG.NamePolicy)
	if !ok {
		return runtimeFactLineageVerifier{}, RuntimeFactLineageFailure{Kind: RuntimeFactLineageInvalidTransition, CFGNode: invalidNode, Expected: w.Value}
	}
	verifier := runtimeFactGraph(w.CFG)
	if verifier.compiled == nil {
		return runtimeFactLineageVerifier{}, RuntimeFactLineageFailure{Kind: RuntimeFactLineageInvalidCFG, CFGNode: w.Node, Expected: w.Value}
	}
	verifier.fact, verifier.transitions = fact, transitions
	return verifier, RuntimeFactLineageFailure{}
}

// The source graph and predecessor index are independent of the value being proved.
func runtimeFactGraph(cfg CFGCertificate) runtimeFactLineageVerifier {
	conservative := runtimeFactConservativeCFG(cfg)
	compiled, reachable := compileRuntimeFactCFG(conservative)
	return runtimeFactLineageVerifier{
		compiled: compiled, nodes: conservative.Nodes, reachable: reachable, reverse: &cfgPredecessorIndex{},
		functionIdentity: cfg.FunctionIdentity, policy: cfg.NamePolicy, syntax: cfg.SyntaxPolicy, profile: cfg.Profile,
		authority: cfg.Authority, shadow: runtimeFactLineageShadowAuthority(cfg), requireShadow: cfg.Authority != nil,
	}
}

func (base *runtimeFactLineageVerifier) verify(w RuntimeFactLineageWitness, recordTrace bool, session *RuntimeFactLineageSession) RuntimeFactLineageResult {
	if w.Node < 0 || w.Node >= len(base.reachable) || !base.reachable[w.Node] {
		return RuntimeFactLineageResult{Failure: RuntimeFactLineageFailure{Kind: RuntimeFactLineageUnreachable, CFGNode: w.Node, Expected: w.Value}}
	}
	verifier := base
	verifier.failure = RuntimeFactLineageFailure{}
	if recordTrace {
		verifier.trace = &runtimeFactTraceBuilder{ids: map[runtimeFactLineageKey]RuntimeFactTraceID{}}
	}
	ok, root := verifier.entry(w.Node, w.Value)
	refinedGraph := false
	if !ok {
		originalFailure := verifier.failure
		originalTrace := RuntimeFactLineageTrace{Fact: verifier.fact, Value: w.Value, Root: root}
		if verifier.trace != nil {
			originalTrace.Nodes, originalTrace.Parents = verifier.trace.nodes, verifier.trace.parents
		}
		retry := *verifier
		verifier = &retry
		refined := refineRuntimeFactEdges(verifier, verifier.fact)
		if refined.changed {
			refinedGraph = true
			verifier.compiled, verifier.reachable = refined.compiled, refined.reachable
			verifier.reverse = nil
			verifier.visiting, verifier.verified = nil, nil
			verifier.failure = RuntimeFactLineageFailure{}
			if verifier.trace != nil {
				verifier.trace = &runtimeFactTraceBuilder{ids: map[runtimeFactLineageKey]RuntimeFactTraceID{}}
			}
			ok, root = verifier.entry(w.Node, w.Value)
			if !ok {
				return RuntimeFactLineageResult{Trace: originalTrace, Failure: originalFailure}
			}
		}
	}
	if ok && session != nil && !refinedGraph {
		session.remember(w, *verifier)
	}
	trace := RuntimeFactLineageTrace{Fact: verifier.fact, Value: w.Value, Root: root, RefinedEdges: verifier.refinedEdges}
	if verifier.trace != nil {
		trace.Nodes, trace.Parents = verifier.trace.nodes, verifier.trace.parents
	}
	if !ok {
		return RuntimeFactLineageResult{Trace: trace, Failure: verifier.failure}
	}
	return RuntimeFactLineageResult{Verified: true, Trace: trace}
}

func runtimeFactLineageShadowAuthority(cfg CFGCertificate) *proofsource.FunctionShadowAuthority {
	if cfg.Authority == nil {
		return nil
	}
	authority, ok := cfg.Authority.IssueFunctionShadowAuthority()
	if !ok {
		return nil
	}
	return &authority
}

type runtimeFactLineageVerifier struct {
	compiled         *CompiledCFG
	nodes            []Node
	reachable        []bool
	transitions      map[int]RuntimeFactTransition
	lookup           func(int, string) (RuntimeFactTransition, bool)
	fact             string
	functionIdentity string
	policy           NamePolicy
	syntax           SyntaxPolicy
	profile          EngineProfile
	authority        *CFGAuthority
	shadow           *proofsource.FunctionShadowAuthority
	requireShadow    bool
	visiting         map[runtimeFactLineageKey]bool
	verified         map[runtimeFactLineageKey]bool
	trace            *runtimeFactTraceBuilder
	failure          RuntimeFactLineageFailure
	refinedEdges     []RuntimeFactEdgeRefinement
	reverse          *cfgPredecessorIndex
}

type runtimeFactTraceBuilder struct {
	nodes   []RuntimeFactTraceNode
	parents []RuntimeFactTraceID
	ids     map[runtimeFactLineageKey]RuntimeFactTraceID
}

func (b *runtimeFactTraceBuilder) add(node RuntimeFactTraceNode, parents ...RuntimeFactTraceID) RuntimeFactTraceID {
	node.FirstParent = uint32(len(b.parents))
	for _, parent := range parents {
		if parent != 0 {
			b.parents = append(b.parents, parent)
		}
	}
	node.ParentCount = uint32(len(b.parents)) - node.FirstParent
	b.nodes = append(b.nodes, node)
	return RuntimeFactTraceID(len(b.nodes))
}

type runtimeFactLineageKey struct {
	node  int
	value Value
}

func runtimeFactTransitions(w RuntimeFactLineageWitness, policies ...NamePolicy) (map[int]RuntimeFactTransition, int, bool) {
	policy := NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	transitions := make(map[int]RuntimeFactTransition, len(w.Transitions))
	for _, transition := range w.Transitions {
		if transition.Node < 0 || transition.Node >= len(w.CFG.Nodes) {
			return nil, transition.Node, false
		}
		if _, exists := transitions[transition.Node]; exists {
			return nil, transition.Node, false
		}
		if !validRuntimeFactTransition(transition, w.Fact, policy) ||
			!runtimeFactTransitionContextCompatible(transition, w.CFG) {
			return nil, transition.Node, false
		}
		transitions[transition.Node] = transition
	}
	return transitions, -1, true
}

func runtimeFactTransitionContextCompatible(transition RuntimeFactTransition, cfg CFGCertificate) bool {
	if transition.Preserve {
		return true
	}
	compatiblePolicy := func(candidate NamePolicy) bool {
		return candidate == (NamePolicy{}) || candidate == cfg.NamePolicy || candidate.Revision() == cfg.NamePolicy.Revision()
	}
	compatibleSyntax := func(candidate SyntaxPolicy) bool {
		return candidate == (SyntaxPolicy{}) || candidate == cfg.SyntaxPolicy || candidate.Revision() == cfg.SyntaxPolicy.Revision()
	}
	checkIdentity := func(identity string) bool {
		return identity == "" || identity == cfg.FunctionIdentity
	}
	checkSite := func(site CallSiteWitness) bool {
		return compatiblePolicy(site.NamePolicy) && compatibleSyntax(site.SyntaxPolicy) &&
			site.Profile == cfg.Profile && checkIdentity(site.FunctionIdentity) &&
			(site.FunctionOwner == "" || cfg.FunctionIdentity != "")
	}
	checkCFG := func(candidate CFGCertificate) bool {
		return sameRuntimeCFGContext(cfg, candidate)
	}
	checkSelector := func(selector *RuntimeSelectorBindingWitness) bool {
		if selector == nil {
			return true
		}
		if !checkCFG(selector.CFG) ||
			!checkCFG(selector.SelectorLineage.CFG) {
			return false
		}
		return selector.TargetLineage == nil || checkCFG(selector.TargetLineage.CFG)
	}
	checkLineageCFG := func(lineage *RuntimeFactLineageWitness) bool {
		return lineage != nil && checkCFG(lineage.CFG)
	}
	checkFact := func(witness RuntimeFactWitness) bool {
		if witness.SystemSlot != nil && (witness.Authority != cfg.Authority || witness.Profile != cfg.Profile) {
			return false
		}
		if witness.Kind == RuntimeFactDirectAssignment && witness.Authority != nil && witness.SystemSlot == nil &&
			(witness.Authority != cfg.Authority || witness.Profile != cfg.Profile || witness.FunctionIdentity != cfg.FunctionIdentity) {
			return false
		}
		if witness.SourceValue != nil && !checkLineageCFG(witness.SourceValue) {
			return false
		}
		if witness.Kind == RuntimeFactMethodResult && witness.Profile != cfg.Profile {
			return false
		}
		if witness.Kind == RuntimeFactNestedIncrement {
			if witness.NestedIncrement == nil || cfg.Authority == nil {
				return false
			}
			statement := witness.NestedIncrement.Statement
			if source := witness.NestedIncrement.SourceCFG; source != nil &&
				(!checkCFG(*source) || witness.NestedIncrement.SourceNode != transition.Node) {
				return false
			}
			if !proofContextCompatible(cfg, statement.Profile, statement.NamePolicy, statement.SyntaxPolicy, statement.Authority) ||
				!proofFunctionShadowCompatible(cfg, statement.FunctionShadowAuthority) {
				return false
			}
		}
		return compatiblePolicy(witness.NamePolicy) && compatibleSyntax(witness.SyntaxPolicy) &&
			checkIdentity(witness.FunctionIdentity) &&
			(witness.FunctionOwner == "" || cfg.FunctionIdentity != "") &&
			checkSelector(witness.Selector) &&
			(witness.CharacterDataElement == nil || checkCFG(witness.CharacterDataElement.CFG) &&
				checkLineageCFG(&witness.CharacterDataElement.CharacterCountAtOrigin) &&
				checkLineageCFG(&witness.CharacterDataElement.CharacterCountAtUse))
	}
	switch {
	case transition.Witness.Kind != 0 || transition.Witness.Fact != "" || transition.Witness.Value.Tracked():
		return checkFact(transition.Witness)
	case transition.Call != nil:
		return checkSite(transition.Call.Site)
	case transition.PreserveCall != nil:
		return checkSite(transition.PreserveCall.Site)
	case transition.PreserveMutation != nil:
		mutation := transition.PreserveMutation
		return compatiblePolicy(mutation.NamePolicy) && compatibleSyntax(mutation.SyntaxPolicy) &&
			(mutation.CharacterTarget == nil || checkLineageCFG(mutation.CharacterTarget) && mutation.CharacterTarget.Node == transition.Node) &&
			(mutation.Write == nil || mutation.Write.Authority == cfg.Authority && mutation.Write.Profile == cfg.Profile &&
				mutation.Write.FunctionIdentity == cfg.FunctionIdentity && checkFact(*mutation.Write))
	case transition.PreserveStatement != nil:
		statement := transition.PreserveStatement
		if !compatiblePolicy(statement.NamePolicy) || !compatibleSyntax(statement.SyntaxPolicy) {
			return false
		}
		if cfg.Authority != nil && statement.FunctionShadowAuthority != nil && !proofFunctionShadowCompatible(cfg, statement.FunctionShadowAuthority) {
			return false
		}
		if statement.Selector != nil && !checkSelector(statement.Selector) {
			return false
		}
		for _, call := range statement.Calls {
			if call.Ref != nil && !checkSite(call.Ref.Actual.Site) {
				return false
			}
		}
		for _, fact := range statement.StringFacts {
			if !checkLineageCFG(&fact.Lineage) {
				return false
			}
		}
		for i := range statement.BreakSelectors {
			if !checkLineageCFG(&statement.BreakSelectors[i]) {
				return false
			}
		}
		return true
	case transition.CharacterDataPreservation != nil:
		witness := transition.CharacterDataPreservation
		return checkCFG(witness.CFG) && (witness.CharacterCount == nil || checkLineageCFG(witness.CharacterCount))
	default:
		return true
	}
}

func validRuntimeFactTransition(transition RuntimeFactTransition, fact string, policies ...NamePolicy) bool {
	policy := NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	count := 0
	if transition.Preserve {
		count++
	}
	if transition.Witness.Kind != 0 || transition.Witness.Fact != "" || transition.Witness.Value.Tracked() {
		count++
	}
	if transition.Call != nil {
		count++
	}
	if transition.PreserveCall != nil {
		count++
	}
	if transition.PreserveMutation != nil {
		count++
	}
	if transition.PreserveStatement != nil {
		count++
	}
	if transition.CharacterDataPreservation != nil {
		count++
	}
	if count != 1 {
		return false
	}
	if transition.Preserve {
		return true
	}
	matchesFact := func(candidate string) bool {
		if candidate == fact {
			return true
		}
		return canonicalRuntimeFactLineageWithPolicy(candidate, policy) == canonicalRuntimeFactLineageWithPolicy(fact, policy)
	}
	if transition.Call != nil {
		return matchesFact(transition.Call.Fact)
	}
	if transition.PreserveCall != nil {
		return matchesFact(transition.PreserveCall.Fact)
	}
	if transition.PreserveMutation != nil {
		return matchesFact(transition.PreserveMutation.Fact)
	}
	if transition.PreserveStatement != nil {
		return matchesFact(transition.PreserveStatement.Fact)
	}
	if transition.CharacterDataPreservation != nil {
		return canonicalRuntimeFactLineageWithPolicy(fact, policy) != ""
	}
	return matchesFact(transition.Witness.Fact)
}

func runtimeFactConservativeCFG(certificate CFGCertificate) CFGCertificate {
	nodes := append([]Node(nil), certificate.Nodes...)
	for index := range nodes {
		nodes[index].Condition = ExprCertificate{}
		if certificate.Authority != nil && nodes[index].DynamicTarget && nodes[index].FormTarget != nil {
			continue
		}
		nodes[index].DynamicTarget = false
		nodes[index].FormTarget = nil
		nodes[index].Target = ""
	}
	return CFGCertificate{
		Nodes: nodes, FunctionIdentity: certificate.FunctionIdentity,
		NamePolicy: certificate.NamePolicy, SyntaxPolicy: certificate.SyntaxPolicy,
		Profile: certificate.Profile, Authority: certificate.Authority,
	}
}

func (v *runtimeFactLineageVerifier) certificate() CFGCertificate {
	return CFGCertificate{
		Nodes: v.nodes, FunctionIdentity: v.functionIdentity,
		NamePolicy: v.policy, SyntaxPolicy: v.syntax, Profile: v.profile,
		Authority: v.authority,
	}
}

func (v *runtimeFactLineageVerifier) entry(node int, value Value) (bool, RuntimeFactTraceID) {
	if !value.Tracked() || node < 0 || node >= len(v.reachable) || !v.reachable[node] {
		return v.reject(RuntimeFactLineageUnreachable, node, value, Unknown())
	}
	key := runtimeFactLineageKey{node: node, value: value}
	if id, verified := v.verifiedEntry(key); verified {
		return true, id
	}
	if v.visiting == nil {
		v.visiting = map[runtimeFactLineageKey]bool{}
		v.verified = map[runtimeFactLineageKey]bool{}
	}
	if v.visiting[key] {
		return v.reject(RuntimeFactLineageCycle, node, value, value)
	}
	v.visiting[key] = true
	defer delete(v.visiting, key)
	predecessors := v.predecessors(node)
	if len(predecessors) == 0 {
		return v.reject(RuntimeFactLineageMissingPredecessor, node, value, Unknown())
	}
	parents, ok := v.predecessorTraces(predecessors, value)
	if !ok {
		return v.rejectJoin(node, value, parents)
	}
	v.verified[key] = true
	if v.trace == nil {
		return true, 0
	}
	id := v.trace.add(RuntimeFactTraceNode{CFGNode: node, Kind: RuntimeFactTraceJoin, Value: value}, parents...)
	v.trace.ids[key] = id
	return true, id
}

func (v *runtimeFactLineageVerifier) verifiedEntry(key runtimeFactLineageKey) (RuntimeFactTraceID, bool) {
	if v.verified == nil || !v.verified[key] {
		return 0, false
	}
	if v.trace == nil {
		return 0, true
	}
	return v.trace.ids[key], true
}

func (v *runtimeFactLineageVerifier) rejectJoin(
	node int,
	value Value,
	parents []RuntimeFactTraceID,
) (bool, RuntimeFactTraceID) {
	if v.trace != nil && len(parents) != 0 && len(v.failure.Frontier) == 0 {
		v.failure.Frontier = append(v.failure.Frontier, parents...)
	}
	if v.failure.Kind == 0 {
		return v.reject(RuntimeFactLineageJoinMismatch, node, value, Unknown())
	}
	return false, 0
}

func (v *runtimeFactLineageVerifier) predecessorTraces(predecessors []uint32, value Value) ([]RuntimeFactTraceID, bool) {
	var parents []RuntimeFactTraceID
	if v.trace != nil {
		parents = make([]RuntimeFactTraceID, 0, len(predecessors))
	}
	for _, raw := range predecessors {
		predecessor := int(raw)
		ok, parent := v.output(predecessor, value)
		if !ok {
			return parents, false
		}
		if v.trace != nil {
			parents = append(parents, parent)
		}
	}
	return parents, true
}

func (v *runtimeFactLineageVerifier) predecessors(node int) []uint32 {
	if v.reverse == nil {
		v.reverse = &cfgPredecessorIndex{}
	}
	return v.reverse.list(v.compiled, node, v.reachable)
}

func (v *runtimeFactLineageVerifier) output(node int, value Value) (bool, RuntimeFactTraceID) {
	transition, ok := v.transition(node)
	if !ok {
		return v.reject(RuntimeFactLineageMissingTransition, node, value, Unknown())
	}
	if v.selectConstructionMayMutate(node, transition) {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	command, _ := sourceCommandWithPolicy(trimSyntaxSpace(v.nodes[node].Source, v.syntax), v.syntax)
	var breakSelectors []RuntimeFactLineageWitness
	if transition.PreserveStatement != nil {
		breakSelectors = transition.PreserveStatement.BreakSelectors
	}
	if (command == "BREAK" || command == "NEXT") && (transition.Preserve || transition.PreserveCall != nil ||
		transition.PreserveStatement != nil || transition.PreserveMutation != nil || transition.CharacterDataPreservation != nil) &&
		!v.breakPreservesFact(node, breakSelectors) {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	if runtimeCharacterFact(v.fact) && (transition.Preserve || transition.PreserveCall != nil ||
		transition.PreserveStatement != nil || transition.PreserveMutation != nil) && !v.characterPreservation(node, transition) {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	switch {
	case transition.CharacterDataPreservation != nil:
		witness := *transition.CharacterDataPreservation
		if witness.Node != node || !sameRuntimeCFGSource(v.certificate(), witness.CFG) ||
			trimSyntaxSpace(witness.Source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) ||
			!VerifyRuntimeCharacterArrayWritePreservation(witness, v.fact, value) {
			return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
		}
		return v.preserve(node, RuntimeFactTracePreserveMutation, value)
	case transition.Preserve:
		return v.outputPreserve(node, value)
	case transition.Call != nil:
		return v.outputCall(node, value, *transition.Call)
	case transition.PreserveCall != nil:
		return v.outputPreserveCall(node, value, *transition.PreserveCall)
	case transition.PreserveMutation != nil:
		return v.outputPreserveMutation(node, value, *transition.PreserveMutation)
	case transition.PreserveStatement != nil:
		return v.outputPreserveStatement(node, value, *transition.PreserveStatement)
	default:
		return v.outputWitness(node, value, transition.Witness)
	}
}

func (v *runtimeFactLineageVerifier) outputPreserve(node int, value Value) (bool, RuntimeFactTraceID) {
	if !runtimeFactPreservesSourceWithPolicy(v.nodes[node].Source, v.policy, v.syntax) {
		source := v.nodes[node].Source
		command, _ := sourceCommandWithPolicy(source, v.syntax)
		if !runtimeFactStructuralCommand(command) || !VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: v.fact, NamePolicy: v.policy, SyntaxPolicy: v.syntax, Profile: v.profile,
			Authority: v.authority, profileBound: true, FunctionShadowAuthority: v.shadow, RequireFunctionShadowAuthority: v.requireShadow,
		}).Certified {
			return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
		}
	}
	return v.preserve(node, RuntimeFactTracePreserve, value)
}

func (v *runtimeFactLineageVerifier) outputCall(node int, value Value, call RuntimeFactCallWitness) (bool, RuntimeFactTraceID) {
	var bound bool
	call.Site, bound = v.bindCallSiteContext(call.Site)
	if !bound {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, call.Value)
	}
	source := call.Site.Statement
	if source == "" {
		source = call.Site.Source
	}
	if trimSyntaxSpace(source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, call.Value)
	}
	if call.Site.FunctionOwner != "" && (v.functionIdentity == "" || call.Site.FunctionIdentity != v.functionIdentity) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, call.Value)
	}
	if !runtimeFactValueSubset(call.Value, value) {
		return v.reject(RuntimeFactLineageValueMismatch, node, value, call.Value)
	}
	if call.Conditional != nil && (call.Conditional.Node != node || !sameRuntimeCFGSource(call.Conditional.CFG, v.certificate())) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, call.Value)
	}
	if call.Input != nil && (call.Input.Node != node || !sameRuntimeCFGSource(call.Input.CFG, v.certificate())) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, call.Value)
	}
	if !VerifyRuntimeFactCall(call) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, call.Value)
	}
	if call.PostKind == RuntimeFactCallPostGlobalIncrement || call.PostKind == RuntimeFactCallPostGlobalMutatingIncrement {
		ok, parent := v.entry(node, call.Previous)
		if !ok {
			return false, parent
		}
		return true, v.addTrace(RuntimeFactTraceNode{CFGNode: node, Kind: RuntimeFactTraceCallPost, Value: call.Value, Previous: call.Previous}, parent)
	}
	return v.origin(node, RuntimeFactTraceCallPost, call.Value, Unknown())
}

func (v *runtimeFactLineageVerifier) outputPreserveCall(node int, value Value, call RuntimeFactCallPreserveWitness) (bool, RuntimeFactTraceID) {
	var bound bool
	call.Site, bound = v.bindCallSiteContext(call.Site)
	if !bound {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, Unknown())
	}
	source := call.Site.Statement
	if source == "" {
		source = call.Site.Source
	}
	if trimSyntaxSpace(source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if call.Site.FunctionOwner != "" && (v.functionIdentity == "" || call.Site.FunctionIdentity != v.functionIdentity) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, Unknown())
	}
	if call.Conditional != nil && (call.Conditional.Node != node || !sameRuntimeCFGSource(call.Conditional.CFG, v.certificate())) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, Unknown())
	}
	if call.Buffer != nil && (call.Buffer.Node != node || !sameRuntimeCFGSource(call.Buffer.CFG, v.certificate())) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, Unknown())
	}
	if !VerifyRuntimeFactCallPreservation(call) {
		return v.reject(RuntimeFactLineageCallUnverified, node, value, Unknown())
	}
	return v.preserve(node, RuntimeFactTracePreserveCall, value)
}

func (v *runtimeFactLineageVerifier) outputPreserveMutation(node int, value Value, witness RuntimeFactMutationPreserveWitness) (bool, RuntimeFactTraceID) {
	if witness.NamePolicy == (NamePolicy{}) {
		witness.NamePolicy = v.policy
	} else if witness.NamePolicy.Revision() != v.policy.Revision() {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	if witness.SyntaxPolicy == (SyntaxPolicy{}) {
		witness.SyntaxPolicy = v.syntax
	} else if witness.SyntaxPolicy.Revision() != v.syntax.Revision() {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	if trimSyntaxSpace(witness.Source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if !VerifyRuntimeFactMutationPreservation(witness) {
		return v.reject(RuntimeFactLineageMutationConflict, node, value, Unknown())
	}
	return v.preserve(node, RuntimeFactTracePreserveMutation, value)
}

func (v *runtimeFactLineageVerifier) outputPreserveStatement(node int, value Value, witness RuntimeStatementPreservationWitness) (bool, RuntimeFactTraceID) {
	if trimSyntaxSpace(witness.Source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	bound, ok := v.bindStatementContext(witness)
	if !ok {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	certificate := v.certificate()
	bound.outputCFG = &certificate
	bound.SourceNode = node
	if runtimeSkippedNestedPrintPreserves(bound, v.functionIdentity) {
		return v.preserve(node, RuntimeFactTracePreserveStatement, value)
	}
	result := VerifyRuntimeStatementPreservation(bound)
	if !result.Certified {
		return v.rejectStatement(result, node, value)
	}
	return v.preserve(node, RuntimeFactTracePreserveStatement, value)
}

func (v *runtimeFactLineageVerifier) outputWitness(node int, value Value, witness RuntimeFactWitness) (bool, RuntimeFactTraceID) {
	if input := witness.copyInput; input != nil && (input.node != node || !input.matches(v.certificate())) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if witness.SourceValue != nil && (witness.SourceValue.Node != node || !sameRuntimeCFGSource(v.certificate(), witness.SourceValue.CFG)) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if witness.NamePolicy == (NamePolicy{}) {
		witness.NamePolicy = v.policy
	} else if witness.NamePolicy.Revision() != v.policy.Revision() {
		return v.reject(RuntimeFactLineageAssignmentUnverified, node, value, witness.Value)
	}
	if witness.SyntaxPolicy == (SyntaxPolicy{}) {
		witness.SyntaxPolicy = v.syntax
	} else if witness.SyntaxPolicy.Revision() != v.syntax.Revision() {
		return v.reject(RuntimeFactLineageAssignmentUnverified, node, value, witness.Value)
	}
	if witness.FunctionOwner != "" && (v.functionIdentity == "" || witness.FunctionIdentity != v.functionIdentity) {
		return v.reject(RuntimeFactLineageAssignmentUnverified, node, value, witness.Value)
	}
	if witness.Selector != nil && (witness.Selector.UseNode != node ||
		!sameRuntimeCFGContext(v.certificate(), witness.Selector.CFG) ||
		RuntimeSourceDigest(witness.Selector.CFG) != RuntimeSourceDigest(v.certificate())) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if witness.CharacterDataElement != nil && (witness.CharacterDataElement.OriginNode != node ||
		!sameRuntimeCFGSource(v.certificate(), witness.CharacterDataElement.CFG)) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, Unknown())
	}
	if trimSyntaxSpace(witness.Source, v.syntax) != trimSyntaxSpace(v.nodes[node].Source, v.syntax) {
		return v.reject(RuntimeFactLineageSourceMismatch, node, value, witness.Value)
	}
	if !runtimeFactValueSubset(witness.Value, value) {
		return v.reject(RuntimeFactLineageValueMismatch, node, value, witness.Value)
	}
	if !VerifyRuntimeFact(witness) {
		return v.reject(RuntimeFactLineageAssignmentUnverified, node, value, witness.Value)
	}
	kind := runtimeFactWitnessTraceKind(witness)
	if witness.Previous.Tracked() {
		ok, parent := v.entry(node, witness.Previous)
		if !ok {
			return false, 0
		}
		return true, v.addTrace(RuntimeFactTraceNode{CFGNode: node, Kind: kind, Value: witness.Value, Previous: witness.Previous}, parent)
	}
	return true, v.addTrace(RuntimeFactTraceNode{CFGNode: node, Kind: kind, Value: witness.Value})
}

func (v *runtimeFactLineageVerifier) bindStatementContext(w RuntimeStatementPreservationWitness) (RuntimeStatementPreservationWitness, bool) {
	if w.NamePolicy == (NamePolicy{}) {
		w.NamePolicy = v.policy
	} else if w.NamePolicy.Revision() != v.policy.Revision() {
		return RuntimeStatementPreservationWitness{}, false
	}
	if w.SyntaxPolicy == (SyntaxPolicy{}) {
		w.SyntaxPolicy = v.syntax
	} else if w.SyntaxPolicy.Revision() != v.syntax.Revision() {
		return RuntimeStatementPreservationWitness{}, false
	}
	if w.FunctionShadowAuthority == nil {
		w.FunctionShadowAuthority = v.shadow
	}
	w.Profile = v.profile
	w.profileBound = true
	w.Authority = v.authority
	w.functionIdentity = v.functionIdentity
	if v.requireShadow {
		if !proofFunctionShadowCompatible(v.certificate(), w.FunctionShadowAuthority) {
			return RuntimeStatementPreservationWitness{}, false
		}
		w.RequireFunctionShadowAuthority = true
	}
	return w, true
}

func (v *runtimeFactLineageVerifier) bindCallSiteContext(site CallSiteWitness) (CallSiteWitness, bool) {
	if site.NamePolicy == (NamePolicy{}) {
		site.NamePolicy = v.policy
	} else if site.NamePolicy.Revision() != v.policy.Revision() {
		return CallSiteWitness{}, false
	}
	if site.SyntaxPolicy == (SyntaxPolicy{}) {
		site.SyntaxPolicy = v.syntax
	} else if site.SyntaxPolicy.Revision() != v.syntax.Revision() {
		return CallSiteWitness{}, false
	}
	site.Profile = v.profile
	site.Authority = v.authority
	site.BindProfile()
	return site, true
}

func (v *runtimeFactLineageVerifier) preserve(node int, kind RuntimeFactTraceKind, value Value) (bool, RuntimeFactTraceID) {
	ok, parent := v.entry(node, value)
	if !ok {
		return false, 0
	}
	return true, v.addTrace(RuntimeFactTraceNode{CFGNode: node, Kind: kind, Value: value}, parent)
}

func (v *runtimeFactLineageVerifier) origin(node int, kind RuntimeFactTraceKind, value, previous Value) (bool, RuntimeFactTraceID) {
	return true, v.addTrace(RuntimeFactTraceNode{CFGNode: node, Kind: kind, Value: value, Previous: previous})
}

func (v *runtimeFactLineageVerifier) addTrace(node RuntimeFactTraceNode, parents ...RuntimeFactTraceID) RuntimeFactTraceID {
	if v.trace == nil {
		return 0
	}
	return v.trace.add(node, parents...)
}

func (v *runtimeFactLineageVerifier) reject(
	kind RuntimeFactLineageFailureKind,
	node int,
	expected, actual Value,
) (bool, RuntimeFactTraceID) {
	if v.trace != nil && v.failure.Kind == 0 {
		v.failure = RuntimeFactLineageFailure{Kind: kind, CFGNode: node, Expected: expected, Actual: actual}
	}
	return false, 0
}

func (v *runtimeFactLineageVerifier) rejectStatement(
	result RuntimeStatementPreservationResult,
	node int,
	expected Value,
) (bool, RuntimeFactTraceID) {
	if v.trace != nil && v.failure.Kind == 0 {
		v.failure = RuntimeFactLineageFailure{
			Kind: result.Failure, CFGNode: node, Expected: expected,
			Command: result.Command, Target: result.Target, Effect: result.Effect,
		}
	}
	return false, 0
}

func runtimeFactWitnessTraceKind(w RuntimeFactWitness) RuntimeFactTraceKind {
	if w.Kind == RuntimeFactNestedIncrement {
		return RuntimeFactTraceIncrement
	}
	if w.Kind == RuntimeFactNamedMutation {
		return RuntimeFactTraceNamedMutation
	}
	_, _, operator, ok := summarySourceAssignmentParts(w.Source)
	if !ok || operator == "=" || operator == "'=" {
		return RuntimeFactTraceAssignment
	}
	if operator == "++" || operator == "--" {
		return RuntimeFactTraceIncrement
	}
	return RuntimeFactTraceCompound
}

func VerifyRuntimeFactMutationPreservation(w RuntimeFactMutationPreserveWitness) bool {
	if len(sourceCallNames(w.Source)) != 0 || sourceAssignmentHasRHSMutation(w.Source) || !VerifyRuntimeFactMutationTargetPreservation(w) {
		return false
	}
	return true
}

type RuntimeFactMutationPreservation struct {
	target string
	policy NamePolicy
}

func CertifyRuntimeScalarMutationPreservation(w RuntimeFactMutationPreserveWitness) (RuntimeFactMutationPreservation, bool) {
	target := canonicalRuntimeFactTargetWithPolicy(w.Target, w.NamePolicy)
	if target == "" || strings.ContainsAny(target, ":@$") || len(sourceCallNames(w.Source)) != 0 ||
		sourceAssignmentHasRHSMutation(w.Source) || !runtimeFactSourceSyntaxValid(w.Source, w.SyntaxPolicy) ||
		VerifyRuntimeMutation(RuntimeMutationClaim{Source: w.Source, Target: w.Target, Kind: RuntimeMutationDirectAssignment, NamePolicy: w.NamePolicy}, w.Declarations) != RuntimeMutationCertified {
		return RuntimeFactMutationPreservation{}, false
	}
	return RuntimeFactMutationPreservation{target: target, policy: w.NamePolicy}, true
}

func (p RuntimeFactMutationPreservation) PreservesScalar(fact string) bool {
	fact = canonicalRuntimeFactLineageWithPolicy(fact, p.policy)
	return p.target != "" && fact != "" && !strings.ContainsAny(fact, ":@$") && !runtimeFactTargetsOverlap(fact, p.target)
}

func sourceAssignmentHasRHSMutation(source string) bool {
	_, right, operator, assignment := summarySourceAssignmentParts(source)
	if !assignment || operator == "++" || operator == "--" || strings.TrimSpace(right) == "" {
		return false
	}
	return withSourceExpression(right, sourceExpressionHasMutation)
}

func sourceExpressionHasMutation(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceUnary && (expression.symbol() == "++" || expression.symbol() == "--" || expression.symbol() == "++post" || expression.symbol() == "--post") {
		return true
	}
	visit := func(child summaryExprRef) bool { return sourceExpressionHasMutation(child) }
	switch node.kind {
	case sourceUnary:
		return visit(expression.child(node.left))
	case sourceBinary:
		return visit(expression.child(node.left)) || visit(expression.child(node.right))
	case sourceConditional:
		return visit(expression.child(node.left)) || visit(expression.child(node.right)) || visit(expression.child(node.third))
	case sourceCall, sourceArray:
		for index := range int(node.count) {
			if visit(expression.arg(index)) {
				return true
			}
		}
	}
	return false
}

type runtimeSourceMutationScan struct {
	overlaps bool
	unknown  bool
}

type runtimeSourceMutationContext struct {
	rootCall        bool
	rootBuiltin     bool
	shadow          *proofsource.FunctionShadowAuthority
	requireShadow   bool
	allowUnknown    bool
	pruneConstants  bool
	evaluateSource  func(summaryExprRef) bool
	functionPresent func(string) (bool, bool)
	scope           effectScope
}

// scanRuntimeSourceMutations finds writes performed while evaluating an
// expression. It follows only branches and arguments that are actually
// evaluated; unknown writes remain conservative.
func scanRuntimeSourceMutations(expression summaryExprRef, fact string, policy NamePolicy, context runtimeSourceMutationContext) runtimeSourceMutationScan {
	result := runtimeSourceMutationScan{}
	var visit func(summaryExprRef, bool, bool)
	visit = func(expression summaryExprRef, dead, root bool) {
		if dead || !expression.valid() {
			return
		}
		node := expression.node()
		switch node.kind {
		case sourceUnary:
			if expression.symbol() == "++" || expression.symbol() == "--" || expression.symbol() == "++post" || expression.symbol() == "--post" {
				target := runtimeSourceMutationTarget(expression.child(node.left), policy)
				if target == "" {
					result.unknown = true
				} else if runtimeFactTargetsOverlap(fact, target) {
					result.overlaps = true
				}
			}
			visit(expression.child(node.left), false, false)
		case sourceBinary:
			visit(expression.child(node.left), false, false)
			rightDead := false
			if context.pruneConstants {
				if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok {
					if _, skipped := pksyntax.ShortCircuit(expression.symbol(), value); skipped {
						rightDead = true
					}
				}
			}
			visit(expression.child(node.right), rightDead, false)
		case sourceConditional:
			visit(expression.child(node.left), false, false)
			thenDead, elseDead := false, false
			if context.pruneConstants {
				if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok && value.Constant() {
					if value.Min == 0 {
						thenDead = true
					} else {
						elseDead = true
					}
				}
			}
			visit(expression.child(node.right), thenDead, false)
			visit(expression.child(node.third), elseDead, false)
		case sourceArray:
			for index := range int(node.count) {
				visit(expression.arg(index), false, false)
			}
		case sourceCall:
			rawName := expression.symbol()
			name := key(rawName)
			builtin := false
			var contract Contract
			if candidate, ok := verifierBuiltinMetadata(rawName, policy); ok && !runtimeSourceFunctionShadowed(context, rawName, policy) {
				contract, builtin = candidate, true
			}
			if !root {
				if !builtin || contract.Disposition != "modeled" {
					if context.allowUnknown {
						builtin = false
					} else {
						result.unknown = true
					}
				} else {
					if runtimeEffectOverlap(summaryEffectMask(contract.Effect), fact, context.scope) {
						result.overlaps = true
					}
					if contract.Transfer == "variable-write" || len(contract.MutationTargets) != 0 {
						result.unknown = true
					}
				}
			}
			if builtin && context.evaluateSource != nil && runtimeSourceEvaluatesArguments(name) &&
				!context.evaluateSource(expression) {
				result.unknown = true
			} else if builtin && runtimeSourceEvaluatesArguments(name) {
				return
			}
			for index := range int(node.count) {
				if builtin && (!root || context.rootBuiltin) && runtimeSourceArgumentSkipped(name, expression, index, context) {
					continue
				}
				visit(expression.arg(index), false, false)
			}
		}
	}
	visit(expression, false, context.rootCall)
	return result
}

func runtimeSourceFunctionShadowed(context runtimeSourceMutationContext, name string, policy NamePolicy) bool {
	if context.shadow != nil {
		if !context.shadow.ValidFor(policy) {
			return true
		}
		return context.shadow.Shadows(name, policy)
	}
	return context.requireShadow
}

func runtimeSourceMutationTarget(expression summaryExprRef, policy NamePolicy) string {
	if !expression.valid() {
		return ""
	}
	node := expression.node()
	name, ok := policy.Normalize(NameVariables, expression.symbol())
	if !ok || name == "" {
		return ""
	}
	if node.kind == sourceIdentifier {
		return canonicalRuntimeFactLineageWithPolicy(name, policy)
	}
	if node.kind != sourceArray || node.count == 0 {
		return ""
	}
	target := runtimeFactArrayPrefix + name
	for index := range int(node.count) {
		value, exact := runtimeMutationExactInteger(expression.arg(index))
		if !exact {
			return ""
		}
		target += ":" + strconv.Itoa(value)
	}
	return canonicalRuntimeFactLineageWithPolicy(target, policy)
}

func runtimeSourceArgumentSkipped(name string, call summaryExprRef, index int, context runtimeSourceMutationContext) bool {
	if name == "GETNUM" || name == "ERDNAME" || name == "FINDELEMENT" || name == "FINDLASTELEMENT" || name == "MATCH" || name == "CMATCH" {
		return index == 0
	}
	if !context.pruneConstants {
		return false
	}
	node := call.node()
	argumentContext := ArgumentEvaluationContext{Eager: 1, FunctionPresent: context.functionPresent}
	argumentContext.ValueAt = func(at int) (Value, bool) {
		if at < 0 || at >= int(node.count) {
			return Unknown(), false
		}
		return evalCompactSourceConstant(call.arg(at))
	}
	return BuiltinArgumentEvaluation(name, index, int(node.count), argumentContext) == ArgumentSkipped
}

// VerifyRuntimeFactMutationTargetPreservation authenticates the direct
// writable target and its disjointness. It does not certify RHS or call effects.
func VerifyRuntimeFactMutationTargetPreservation(w RuntimeFactMutationPreserveWitness) bool {
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy)
	target := canonicalRuntimeFactTargetWithPolicy(w.Target, w.NamePolicy)
	if w.CharacterTarget != nil {
		return verifyRuntimeCharacterScalarWritePreserves(w, fact, target)
	}
	if write := w.Write; write != nil {
		if write.Kind != RuntimeFactDirectAssignment || write.Authority == nil || write.Source != w.Source || write.Target != w.Target || write.NamePolicy != w.NamePolicy ||
			write.SyntaxPolicy != w.SyntaxPolicy || write.Authority.Profile() != write.Profile ||
			write.Authority.PolicyRevision() != w.NamePolicy.Revision() || !write.Authority.SyntaxMatches(w.SyntaxPolicy) ||
			!runtimeFactFunctionOwnerValid(*write) || !VerifyRuntimeFact(*write) {
			return false
		}
		scope := func(name string) string {
			loc := storage.ParseFact(name)
			base, ok := storage.ScopedName(w.NamePolicy, loc.Base, write.FunctionOwner)
			if !ok {
				return ""
			}
			loc.Base = base
			return loc.String()
		}
		if scope(canonicalRuntimeFactLineageWithPolicy(write.Fact, w.NamePolicy)) != scope(target) {
			return false
		}
		fact, target = scope(fact), scope(target)
	}
	if fact == "" || target == "" || runtimeFactMutationTargetsOverlap(fact, target, w.Declarations, w.NamePolicy) || !runtimeFactSourceSyntaxValid(w.Source, w.SyntaxPolicy) {
		return false
	}
	if w.Write != nil {
		return true
	}
	return VerifyRuntimeMutation(RuntimeMutationClaim{
		Source: w.Source, Target: w.Target, Kind: RuntimeMutationDirectAssignment, NamePolicy: w.NamePolicy,
	}, w.Declarations) == RuntimeMutationCertified
}

func verifyRuntimeCharacterScalarWritePreserves(w RuntimeFactMutationPreserveWitness, fact, target string) bool {
	location := storage.ParseFact(fact)
	contract, known := summarySystemVariableWithPolicy(target, w.NamePolicy)
	if !known || contract.storage != systemVariableCharacter || contract.rank != 0 || !contract.writable ||
		location.Base != target || !location.Array || !location.Indexed || !location.ExactIndexes() || strings.Contains(location.Indexes, ":") ||
		!runtimeFactSourceSyntaxValid(w.Source, w.SyntaxPolicy) {
		return false
	}
	selector := w.CharacterTarget
	if selector.CFG.Authority == nil || selector.Node < 0 || selector.Node >= len(selector.CFG.Nodes) ||
		selector.CFG.NamePolicy.Revision() != w.NamePolicy.Revision() || selector.CFG.SyntaxPolicy.Revision() != w.SyntaxPolicy.Revision() ||
		selector.CFG.Nodes[selector.Node].Source != w.Source || selector.Fact != "TARGET" || !selector.Value.Constant() ||
		selector.Value.Min < 0 || !VerifyRuntimeFactLineage(*selector) || strconv.Itoa(selector.Value.Min) == location.Indexes {
		return false
	}
	left, right, op, ok := summarySourceAssignmentParts(w.Source)
	if !ok || canonicalRuntimeFactTargetWithPolicy(left, w.NamePolicy) != target {
		return false
	}
	if op == "'=" {
		literal, exact := runtimeFactLiteral(right)
		if !exact || literal.Kind != StringValue {
			return false
		}
	} else if op == "=" {
		if _, plain := runtimelex.PlainFormText(right); !plain {
			return false
		}
	} else {
		return false
	}
	return VerifyRuntimeMutation(RuntimeMutationClaim{
		Source: w.Source, Target: w.Target, Kind: RuntimeMutationDirectAssignment, NamePolicy: w.NamePolicy,
	}, w.Declarations) == RuntimeMutationCertified
}

func runtimeFactMutationTargetsOverlap(fact, target string, declarations []MutationDeclaration, policy NamePolicy) bool {
	if !runtimeFactTargetsOverlap(fact, target) {
		return false
	}
	return !runtimeFactScalarElementDisjoint(fact, target, declarations, policy)
}

func runtimeFactScalarElementDisjoint(fact, target string, declarations []MutationDeclaration, policy NamePolicy) bool {
	factBase, factArray := runtimeFactArrayBase(fact)
	targetBase, targetArray := runtimeFactArrayBase(target)
	if !factArray {
		factBase = fact
	}
	if !targetArray {
		targetBase = target
	}
	if factArray == targetArray || factBase != targetBase {
		return false
	}
	element := fact
	if !factArray {
		element = target
	}
	location := storage.ParseFact(element)
	if !location.Array || !location.Indexed || location.IsZeroElement() || strings.Contains(location.Indexes, ":") {
		return false
	}
	index, err := strconv.Atoi(location.Indexes)
	if err != nil || index == 0 || !runtimeFactOrdinaryRankOneDeclaration(factBase, declarations, policy) {
		return false
	}
	return true
}

func runtimeFactOrdinaryRankOneDeclaration(base string, declarations []MutationDeclaration, policy NamePolicy) bool {
	if name, ok := policy.Normalize(NameVariables, base); ok {
		if spec, found := contracts.SystemVariable(name); found && spec.Storage == contracts.VariableGlobal && spec.Value == contracts.VariableInteger &&
			spec.Rank == 1 && spec.Writable && !spec.Constant && spec.EmueraEM && spec.Emuera1824 {
			return true
		}
	}
	info, found := runtimeMutationDeclarationWithPolicy(base, declarations, policy)
	if !found || info.rank != 1 || info.constant || info.stringValue {
		return false
	}
	for _, declaration := range declarations {
		command, rest := sourceCommand(trimSyntaxSpace(declaration.Source, defaultSyntaxPolicy()))
		if command != "#DIM" {
			continue
		}
		before, _, _ := strings.Cut(rest, ",")
		before, _, _ = strings.Cut(before, "=")
		fields := sourceSyntaxFields(before)
		if len(fields) == 0 {
			continue
		}
		name, ok := policy.Normalize(NameVariables, trimSyntaxSpace(fields[len(fields)-1], defaultSyntaxPolicy()))
		if ok && name == base {
			for _, field := range fields[:len(fields)-1] {
				if key(field) == "CHARADATA" {
					return false
				}
			}
			return true
		}
	}
	return false
}

func runtimeFactTargetsOverlap(fact, target string) bool {
	return storage.FactsMayOverlap(fact, target)
}

func runtimeFactArrayBase(fact string) (string, bool) {
	location := storage.ParseFact(fact)
	if location.Array && location.Indexed && location.Base != "" {
		return location.Base, true
	}
	return "", false
}

func runtimeFactValueSubset(value, bound Value) bool {
	if !value.Tracked() || !bound.Tracked() || value.Kind != bound.Kind {
		return false
	}
	if value.Kind == StringValue {
		return value.Text == bound.Text
	}
	return value.Min >= bound.Min && value.Max <= bound.Max
}

func runtimeFactPreservesSourceWithPolicy(source string, policy NamePolicy, syntax SyntaxPolicy) bool {
	source = strings.TrimSpace(source)
	if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") || strings.HasPrefix(source, "$") {
		return true
	}
	command, _ := sourceCommandWithPolicy(source, syntax)
	if !runtimeFactSourceCallsPreserveWithPolicy(source, policy, syntax) {
		return false
	}
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "CATCH", "ENDCATCH":
		return true
	default:
		return false
	}
}

func runtimeFactSourceCallsPreserve(source string, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	return runtimeFactSourceCallsPreserveWithPolicy(source, policy, defaultSyntaxPolicy())
}

func runtimeFactSourceCallsPreserveWithPolicy(source string, policy NamePolicy, syntax SyntaxPolicy) bool {
	if command, operands := sourceCommandWithPolicy(source, syntax); runtimeFactStructuralCommand(command) {
		source = operands
	}
	if strings.Contains(source, `@"`) {
		return false
	}
	if strings.TrimSpace(source) == "" {
		return true
	}
	var calls []summaryExprRef
	if !withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		runtimeSourceExpressionCalls(expression, &calls)
		return true
	}) {
		return false
	}
	for _, call := range calls {
		if !summaryPureBuiltinWithPolicy(call.symbol(), policy) {
			return false
		}
	}
	return true
}
