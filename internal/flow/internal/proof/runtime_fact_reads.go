package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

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

func (v runtimeFactLineageVerifier) stableFactCache(name string) *runtimeLineageFactCache {
	if v.lineage == nil || !v.lineage.stable || v.withoutStringFacts || len(v.breakSelectorGuard) != 0 || len(v.lineage.activeFacts) != 0 || v.proof == nil {
		return nil
	}
	authority := v.proof.CfgAuthority
	if authority == nil || !authority.Valid() || authority.Catalog() == nil || !authority.Catalog().HasPrivateSnapshot() {
		return nil
	}
	return v.lineage.fact(name)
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
	cache := v.stableFactCache(fact)
	if cache != nil {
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
			// An unrelated assignment preserves the fact. Its RHS call
			// cannot establish the origin of the previous assignment.
			if _, assigned := flowcfg.CfgNodeIR(node).CachedAssignment(); assigned {
				continue
			}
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
		if effect, ok := v.directAssignmentRuntimeEffect(flowcfg.CfgNodeIR(node), fact); ok && runtimeFlowFactTargetFor(flowcfg.CfgNodeIR(node), effect.Target) != fact {
			return finish(true, blocked)
		}
		if _, _, _, _, ok := v.CharacterDataArrayWrite(index); ok {
			return finish(true, blocked)
		}
		if ir := flowcfg.CfgNodeIR(node); v.proof != nil && (strings.Contains(ir.Statement().Text, "++") || strings.Contains(ir.Statement().Text, "--")) {
			if witness, ok := v.copiedValue(index, ir, fact); ok && pklineage.VerifyRuntimeFact(witness) {
				return finish(true, blocked)
			}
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
	if _, found := v.directAssignmentRuntimeEffect(ir, fact); found {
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

func (v runtimeFactLineageVerifier) provesCorrelation(at int, name string, value flowvalue.Value) bool {
	return v.proof != nil && v.states.ProvesCorrelation(at, name, value) && v.proof.CfgAuthority.Valid()
}

func (v runtimeFactLineageVerifier) VerifyOrigin(at int, name string, value flowvalue.Value) (verified bool) {
	if v.proof == nil || v.provesCorrelation(at, name, value) {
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
	cached := v.stableFactCache(name)
	if cached != nil {
		defer func() {
			if verified {
				cached.originAt, cached.originValue, cached.originCached = at, value, true
			}
		}()
	}
	for index := at - 1; index >= 0; index-- {
		if cached != nil && cached.originCached && cached.originAt == index+1 && cached.originValue == value && v.proof.CfgAuthority.Valid() {
			return true
		}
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
	if witness, valid := v.copiedValue(index, flowcfg.CfgNodeIR(node), name); valid && witness.Value == flowcertificate.KernelProofValue(value) {
		return runtimeOriginIncoming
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
	if effect, ok := v.directAssignmentRuntimeEffect(flowcfg.CfgNodeIR(node), name); ok && runtimeFlowFactTargetFor(flowcfg.CfgNodeIR(node), effect.Target) != name {
		return runtimeOriginIncoming
	}
	if _, _, _, _, ok := v.CharacterDataArrayWrite(index); ok {
		return runtimeOriginIncoming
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
		effect, found = v.directAssignmentRuntimeEffect(ir, name)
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
			if _, found := v.directAssignmentRuntimeEffect(ir, fact); found {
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
	origin, previous, found := v.writeOrigin(ir, state, name)
	if !found || !previous.Tracked() {
		return previous, false
	}
	return previous, v.VerifyOrigin(index, origin, previous)
}

func (v runtimeFactLineageVerifier) VerifyIncomingOrigin(at int, name string, value flowvalue.Value) bool {
	cache := v.stableFactCache(name)
	if cache != nil && v.lineage.reads != nil && flowstate.ClassifyFactFamily(name) == flowstate.FactScalar &&
		v.lineage.reads.Verify(at, name, flowcertificate.KernelProofValue(value)) {
		return true
	}
	if cache != nil && cache.bound && cache.session.VerifyBoundEntry(at, flowcertificate.KernelProofValue(value), v.proof.CfgAuthority) {
		return true
	}
	witness, ok := v.RuntimeFactLineageWitness(at, name, value)
	if !ok {
		return false
	}
	if v.lineage == nil || v.withoutStringFacts || len(v.breakSelectorGuard) != 0 {
		return pklineage.VerifyRuntimeFactLineage(witness)
	}
	current := v.lineage.fact(name)
	// Character writes and nested proofs can build different transitions for each use.
	current.bound = current == cache && flowstate.ClassifyFactFamily(name) == flowstate.FactScalar && len(v.lineage.characterWrites) == 0
	return current.session.Verify(witness)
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
	cfg := v.sourceCFG(at)
	transitions := v.RuntimeFactLineageTransitions(name)
	if name == "CHARANUM" {
		transitions = v.CharacterDataCountTransitions(transitions)
	}
	declaration, characterDataFact := v.CharacterDataFactDeclaration(at, name)
	var countTemplate *pklineage.RuntimeFactLineageWitness
	if v.proof != nil {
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

func (v runtimeFactLineageVerifier) sourceCFG(at int) graph.CFGCertificate {
	return graph.CFGCertificate{
		Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[at])),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
	}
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
	cacheable := v.lineage != nil && !v.withoutStringFacts && len(v.breakSelectorGuard) == 0 && name != "CHARANUM"
	if cacheable && strings.HasPrefix(name, flowvalue.AbstractArrayPrefix) {
		cacheable = len(v.lineage.activeFacts) <= 1
	}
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
