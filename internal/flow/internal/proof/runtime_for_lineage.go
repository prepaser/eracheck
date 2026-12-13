package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func firstRuntimeProof(proofs []*flowcertificate.SourceAuthorities) *flowcertificate.SourceAuthorities {
	if len(proofs) != 0 {
		return proofs[0]
	}
	return nil
}

// verifyIncomingForFact authenticates a range fact established by a literal
// FOR header. It is intentionally independent of exact assignment lineage.
func (v runtimeFactLineageVerifier) VerifyIncomingForFact(at int, state flowstate.Reader, fact string) bool {
	_, ok := v.IncomingForTrace(at, state, fact)
	return ok
}

func (v runtimeFactLineageVerifier) IncomingForTrace(at int, state flowstate.Reader, fact string) (pklineage.RuntimeFactLineageTrace, bool) {
	if at < 0 || at >= len(v.nodes) || state == nil {
		return pklineage.RuntimeFactLineageTrace{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || value.Proof != flowvalue.AbstractRangeProof && value.Proof != flowvalue.AbstractJoinProof || !value.Known() {
		return pklineage.RuntimeFactLineageTrace{}, false
	}
	for start := at - 1; start >= 0; start-- {
		if contracts.ExecutionFor(v.nodes[start].Command()).Operation != contracts.OpFor {
			continue
		}
		end, ok := forLineageEnd(v.nodes, start)
		if !ok || at <= start || at >= end {
			continue
		}
		ir := flowcfg.CfgNodeIR(v.nodes[start])
		operands := ir.CachedOperands()
		counter, counterOK := operands.At(0)
		if !counterOK || counter.Name() == "" || !flowstate.ReaderIdentifierPolicy(state).Equal(pkpolicy.NameVariables, counter.Name(), fact) {
			continue
		}
		startCert, endCert, stepCert, startOK, endOK, stepOK := forLineageRangeCertificates(ir, operands, counter, state)
		if !startOK || !endOK || !stepOK {
			continue
		}
		body := v.ForRangeBody(start, end, fact, state, nil)
		if body == nil {
			continue
		}
		witness := pklineage.ForRangeLineageWitness{
			Header: v.nodes[start].Text(), Next: v.nodes[end].Text(), Counter: counter.Name(),
			CFG:        graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: ir.NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(v.nodes[start]), Profile: v.RuntimeProfile(), Authority: v.RuntimeCFGAuthority()},
			HeaderNode: start, NextNode: end, UseNode: at,
			Start: startCert, End: endCert, Step: stepCert, Value: flowcertificate.KernelProofValue(value), Body: body,
		}
		if trace, ok := pklineage.TraceForRangeLineage(witness, start); ok {
			return trace, true
		}
		if declaration, scope, scopeDeclaration, scopeHeader, declarationOK := v.ForCounterDeclaration(start, counter.Name()); declarationOK {
			if trace, ok := pklineage.TraceForCounterLineage(pklineage.ForCounterLineageWitness{
				ForRangeLineageWitness: witness, Declaration: declaration,
				Scope: scope, ScopeDeclaration: scopeDeclaration, ScopeHeader: scopeHeader,
				FunctionShadowAuthority:        v.proof.FunctionShadowAuthority,
				RequireFunctionShadowAuthority: v.proof.DeclarationCatalog() != nil,
			}, witness.HeaderNode); ok {
				return trace, true
			}
		}
	}
	return pklineage.RuntimeFactLineageTrace{}, false
}

func (v runtimeFactLineageVerifier) ForCounterDeclaration(start int, counter string) (pklineage.MutationDeclaration, []string, int, int, bool) {
	if v.proof == nil || start < 0 || start >= len(v.nodes) {
		return pklineage.MutationDeclaration{}, nil, 0, 0, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(v.nodes[start]).Index())
	owner := v.proof.Evidence.Owner(statement)
	declarations := v.proof.Evidence.Locals[flowcertificate.RuntimeLocalEvidenceKey(owner, counter, v.proof.NamePolicy)]
	if len(declarations) != 1 {
		return pklineage.MutationDeclaration{}, nil, 0, 0, false
	}
	var function *model.FunctionSymbol
	for index := range v.proof.Evidence.Functions {
		candidate := &v.proof.Evidence.Functions[index]
		if flowir.Key(candidate.Name) == flowir.Key(owner) && statement >= candidate.Range.Start && statement < candidate.Range.End {
			function = candidate
			break
		}
	}
	if function == nil || function.Range.End <= function.Range.Start {
		return pklineage.MutationDeclaration{}, nil, 0, 0, false
	}
	scope := make([]string, 0, function.Range.End-function.Range.Start)
	declarationIndex, headerIndex := -1, -1
	for id := function.Range.Start; id < function.Range.End; id++ {
		record := v.proof.Reader.StatementRef(id)
		if record == nil {
			return pklineage.MutationDeclaration{}, nil, 0, 0, false
		}
		source := v.proof.Reader.Text(record.Text)
		scope = append(scope, source)
		index := len(scope) - 1
		if id == statement {
			headerIndex = index
		}
		if source == declarations[0].Source {
			if declarationIndex >= 0 {
				return pklineage.MutationDeclaration{}, nil, 0, 0, false
			}
			declarationIndex = index
		}
	}
	if declarationIndex < 0 || headerIndex <= declarationIndex {
		return pklineage.MutationDeclaration{}, nil, 0, 0, false
	}
	return declarations[0], scope, declarationIndex, headerIndex, true
}

// forRangeBody preserves the flat source order required by the outer CFG
// certificate while attaching a recursively authenticated witness to each
// nested FOR entry.
func (v runtimeFactLineageVerifier) ForRangeBody(start, end int, fact string, state flowstate.Reader, protected []string) []pklineage.ForRangeLineageStatement {
	if start < 0 || end <= start || end > len(v.nodes) || len(protected) >= 64 {
		return nil
	}
	body := make([]pklineage.ForRangeLineageStatement, end-start-1)
	parentCounter := ""
	operands := flowcfg.CfgNodeIR(v.nodes[start]).CachedOperands()
	if counter, ok := operands.At(0); ok {
		parentCounter = counter.Name()
	}
	for i := start + 1; i < end; i++ {
		ir := flowcfg.CfgNodeIR(v.nodes[i])
		staticCalls := v.RuntimeFactStatementStaticCalls(v.nodes[i], fact)
		if parentCounter != "" {
			staticCalls = appendUniqueForRangeStaticCalls(staticCalls, v.RuntimeFactStatementStaticCalls(v.nodes[i], parentCounter))
		}
		for _, protectedFact := range protected {
			staticCalls = appendUniqueForRangeStaticCalls(staticCalls, v.RuntimeFactStatementStaticCalls(v.nodes[i], protectedFact))
		}
		statement := pklineage.ForRangeLineageStatement{
			Source: v.nodes[i].Text(), SyntaxPolicy: v.RuntimeStatementSyntax(v.nodes[i]), Calls: v.RuntimeFactStatementCalls(v.nodes[i]),
			StaticCalls: staticCalls,
		}
		if v.proof != nil {
			statement.FunctionShadowAuthority = v.proof.FunctionShadowAuthority
			statement.RequireFunctionShadowAuthority = v.proof.DeclarationCatalog() != nil
			statement.Declarations = v.RuntimeFactStatementDeclarations(v.nodes[i], ir)
		}
		if contracts.ExecutionFor(v.nodes[i].Command()).Operation == contracts.OpFor {
			nestedEnd, ok := forLineageEnd(v.nodes, i)
			if !ok || nestedEnd >= end {
				return nil
			}
			counters := append(append([]string(nil), protected...), parentCounter)
			child := v.ForRangeWitness(i, nestedEnd, fact, state, counters)
			if child == nil {
				return nil
			}
			statement.Nested = child
		}
		body[i-start-1] = statement
	}
	return body
}

func appendUniqueForRangeStaticCalls(dst, src []pklineage.RuntimeFactCallPreserveWitness) []pklineage.RuntimeFactCallPreserveWitness {
	for _, candidate := range src {
		duplicate := false
		for _, existing := range dst {
			if existing.Fact == candidate.Fact && existing.Site.Source == candidate.Site.Source && existing.Site.Target == candidate.Site.Target {
				duplicate = true
				break
			}
		}
		if !duplicate {
			dst = append(dst, candidate)
		}
	}
	return dst
}

func (v runtimeFactLineageVerifier) ForRangeWitness(start, end int, fact string, state flowstate.Reader, protected []string) *pklineage.ForRangeLineageWitness {
	if start < 0 || end <= start || end >= len(v.nodes) || contracts.ExecutionFor(v.nodes[start].Command()).Operation != contracts.OpFor || contracts.ExecutionFor(v.nodes[end].Command()).Operation != contracts.OpNext {
		return nil
	}
	ir := flowcfg.CfgNodeIR(v.nodes[start])
	operands := ir.CachedOperands()
	counter, ok := operands.At(0)
	if !ok || counter.Name() == "" {
		return nil
	}
	startCert, endCert, stepCert, startOK, endOK, stepOK := forLineageRangeCertificates(ir, operands, counter, state)
	if !startOK || !endOK || !stepOK {
		return nil
	}
	value, ok := pklineage.ForRangeLineageValue(startCert, endCert, stepCert)
	if !ok {
		return nil
	}
	body := v.ForRangeBody(start, end, fact, state, protected)
	if body == nil {
		return nil
	}
	segment := append([]flowcfg.Node(nil), v.nodes[start:end+1]...)
	return &pklineage.ForRangeLineageWitness{
		Header: v.nodes[start].Text(), Next: v.nodes[end].Text(), Counter: counter.Name(),
		CFG: graph.CFGCertificate{Nodes: runtimeFactLineageNodes(segment), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: ir.NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(v.nodes[start]), Profile: v.RuntimeProfile(), Authority: v.RuntimeCFGAuthority()}, HeaderNode: 0,
		NextNode: end - start, UseNode: 1, Start: startCert, End: endCert, Step: stepCert,
		Value: value, Body: body, ProtectedCounters: protected,
	}
}

func (v runtimeFactLineageVerifier) RuntimeCFGAuthority() *graph.CFGAuthority {
	if v.proof == nil {
		return nil
	}
	return v.proof.CfgAuthority
}

func (v runtimeFactLineageVerifier) RuntimeProfile() pkvalue.EngineProfile {
	if v.proof == nil {
		return pkvalue.EngineCommon
	}
	return v.proof.Profile
}

func (v runtimeFactLineageVerifier) RuntimeStatementSyntax(node flowcfg.Node) pkpolicy.SyntaxPolicy {
	if v.proof != nil {
		return v.proof.SyntaxPolicy
	}
	return flowcfg.CfgNodeSyntaxPolicy(node)
}

func (v runtimeFactLineageVerifier) RuntimeFactStatementCalls(node flowcfg.Node) []pklineage.RuntimeExpressionCallPreservationWitness {
	var calls []pklineage.RuntimeExpressionCallPreservationWitness
	for _, invocation := range v.invocations[node.Location()] {
		summary, ok := v.effects[invocation.Target]
		if !ok || invocation.Optional || invocation.Tail {
			continue
		}
		calls = append(calls, pklineage.RuntimeExpressionCallPreservationWitness{
			Target: invocation.Target, Token: summary.PreservationToken, Revision: summary.SourceRevision,
			Ref: v.RefExpressionPreservation(node, invocation, summary, calls),
		})
	}
	return calls
}

func (v runtimeFactLineageVerifier) RuntimeFactStatementStaticCalls(node flowcfg.Node, fact string) []pklineage.RuntimeFactCallPreserveWitness {
	var calls []pklineage.RuntimeFactCallPreserveWitness
	for _, invocation := range v.invocations[node.Location()] {
		if invocation.Optional || invocation.Tail {
			continue
		}
		summary, ok := v.effects[invocation.Target]
		if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) {
			continue
		}
		site, ok := flowcertificate.RuntimeFactCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
		if !ok {
			continue
		}
		calls = append(calls, pklineage.RuntimeFactCallPreserveWitness{
			Site: site, Fact: fact, Token: summary.PreservationToken, Revision: summary.SourceRevision,
		})
	}
	return calls
}

func forLineageEnd(nodes []flowcfg.Node, start int) (int, bool) {
	depth := 0
	for i := start + 1; i < len(nodes); i++ {
		switch contracts.ExecutionFor(nodes[i].Command()).Operation {
		case contracts.OpFor:
			depth++
		case contracts.OpNext:
			if depth == 0 {
				return i, true
			}
			depth--
		}
	}
	return 0, false
}

// preserveEnclosingForRangeState keeps an enclosing literal-loop interval
// across an inner NEXT. NEXT still clears every other mutable fact; the
// matching counter itself is deliberately removed because it has reached the
// loop boundary. The body must be independently harmless before a range is
// restored; proof lineage performs the final source-bound check later.
func preserveEnclosingForRangeState(nodes []flowcfg.Node, at int, before flowstate.Reader, after flowstate.Editor, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if at < 0 || at >= len(nodes) || contracts.ExecutionFor(nodes[at].Command()).Operation != contracts.OpNext || before == nil || after == nil {
		return
	}
	_, counterName, _ := matchingForCounter(nodes, at)
	var ranges []struct {
		name  flowstate.FactKey
		value flowvalue.Value
	}
	before.RangeFacts(func(name flowstate.FactKey, value flowvalue.Value) bool {
		if name.Name != counterName && (value.Proof == flowvalue.AbstractRangeProof || value.Proof == flowvalue.AbstractJoinProof) {
			verifier := runtimeFactLineageVerifier{nodes: nodes, effects: effects, invocations: invocations, proof: firstRuntimeProof(proofs)}
			if _, ok := verifier.IncomingForTrace(at, before, name.Name); !ok {
				return true
			}
			ranges = append(ranges, struct {
				name  flowstate.FactKey
				value flowvalue.Value
			}{name: name, value: value})
		}
		return true
	})
	for _, fact := range ranges {
		after.SetFact(fact.name, fact.value)
	}
	verifier := runtimeFactLineageVerifier{nodes: nodes, effects: effects, invocations: invocations, proof: firstRuntimeProof(proofs)}
	for _, start := range enclosingForStarts(nodes, at) {
		operands := flowcfg.CfgNodeIR(nodes[start]).CachedOperands()
		counter, ok := operands.At(0)
		if !ok || counter.Name() == "" || flowir.StateName(flowcfg.CfgNodeIR(nodes[start]).NamePolicy(), pkpolicy.NameVariables, counter.Name()) == counterName {
			continue
		}
		name := flowir.StateName(flowcfg.CfgNodeIR(nodes[start]).NamePolicy(), pkpolicy.NameVariables, counter.Name())
		if _, exists := before.LookupFact(flowstate.NewFactKey(name)); exists {
			continue
		}
		end, ok := forLineageEnd(nodes, start)
		if !ok {
			continue
		}
		witness := verifier.ForRangeWitness(start, end, name, before, enclosingForCounters(nodes, start))
		if witness == nil {
			continue
		}
		witness.CFG = graph.CFGCertificate{Nodes: runtimeFactLineageNodes(nodes), NamePolicy: flowcfg.CfgNodeIR(nodes[start]).NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(nodes[start]), Profile: verifier.RuntimeProfile(), Authority: verifier.RuntimeCFGAuthority()}
		witness.HeaderNode, witness.NextNode, witness.UseNode = start, end, at
		trace, ok := pklineage.TraceForRangeLineage(*witness, start)
		if !ok || !trace.Value.Known() {
			continue
		}
		value := flowvalue.WithAbstractDependency(flowvalue.Interval(trace.Value.Min, trace.Value.Max), flowvalue.AbstractRangeProof, name)
		after.SetFact(flowstate.NewFactKey(name), value)
	}
}

// preserveForCounterExitState restores the value written by NEXT after the
// loop has completed. BREAK has a separate runtime transition: FOR and
// REPEAT advance their counter once before leaving, while WHILE and DO do
// not. Both transitions are kept source-bound and fail closed on overflow.
func preserveForCounterExitState(nodes []flowcfg.Node, at int, before flowstate.Reader, after flowstate.Editor, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if at < 0 || at >= len(nodes) || before == nil || after == nil {
		return
	}
	if contracts.ExecutionFor(nodes[at].Command()).Operation == contracts.OpBreak {
		preserveForCounterBreakState(nodes, at, before, after, effects, invocations, proofs...)
		return
	}
	if contracts.ExecutionFor(nodes[at].Command()).Operation != contracts.OpNext {
		return
	}
	start, counterName, ok := matchingForCounter(nodes, at)
	if !ok || counterName == "" {
		return
	}
	floweval.InvalidateForReferenceAliases(flowcfg.CfgNodeIR(nodes[start]), after)
	floweval.InvalidateForCounter(flowcfg.CfgNodeIR(nodes[start]), after)
	if counterReusedByEnclosingFor(nodes, start, counterName, before) {
		return
	}
	value, found := before.LookupFact(flowstate.NewFactKey(counterName))
	if !found || value.Proof != flowvalue.AbstractRangeProof && value.Proof != flowvalue.AbstractJoinProof || !value.Known() {
		return
	}
	verifier := runtimeFactLineageVerifier{nodes: nodes, effects: effects, invocations: invocations, proof: firstRuntimeProof(proofs)}
	witness := verifier.ForRangeWitness(start, at, counterName, before, enclosingForCounters(nodes, start))
	if witness == nil {
		return
	}
	witness.UseNode = witness.NextNode
	trace, ok := pklineage.TraceForRangeLineage(*witness, witness.HeaderNode)
	if !ok || !trace.Value.Known() {
		return
	}
	step, ok := pkexpr.Verify(witness.Step)
	if !ok || !step.Constant() {
		return
	}
	last := trace.Value.Max
	if step.Min < 0 {
		last = trace.Value.Min
	}
	final, ok := flowir.AddChecked(last, step.Min)
	if !ok {
		return
	}
	finalValue := flowvalue.WithAbstractDependency(flowvalue.Constant(final), flowvalue.AbstractRangeProof, counterName)
	after.SetFact(flowstate.NewFactKey(counterName), finalValue)
	first, firstOK := flowcfg.CfgNodeIR(nodes[start]).CachedOperands().At(0)
	if firstOK {
		if firstName, nameOK := forCounterFactName(first, before); nameOK {
			if firstName != counterName {
				after.SetFact(flowstate.NewFactKey(firstName), flowvalue.WithAbstractDependency(flowvalue.Constant(final), flowvalue.AbstractRangeProof, firstName))
			}
			if alias := floweval.ForCounterAlias(first, firstName, before); alias != "" {
				after.SetFact(flowstate.NewFactKey(alias), flowvalue.WithAbstractDependency(flowvalue.Constant(final), flowvalue.AbstractRangeProof, alias))
			}
		}
	}
}

func preserveForCounterBreakState(nodes []flowcfg.Node, at int, before flowstate.Reader, after flowstate.Editor, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	start := flowcfg.EnclosingLoopStart(nodes, at)
	if start < 0 {
		return
	}
	switch contracts.ExecutionFor(nodes[start].Command()).Operation {
	case contracts.OpRepeat:
		value, found := before.LookupFact(flowstate.NewFactKey("COUNT"))
		flowstate.DeleteAbstractWriteFact(after, "COUNT")
		if !found || !value.IsConstant() {
			return
		}
		final, ok := flowir.AddChecked(value.Min, 1)
		if !ok {
			return
		}
		after.SetFact(flowstate.NewFactKey("COUNT"), flowvalue.WithAbstractDependency(flowvalue.Constant(final), flowvalue.AbstractRangeProof, "COUNT"))
	case contracts.OpFor:
		floweval.InvalidateForReferenceAliases(flowcfg.CfgNodeIR(nodes[start]), after)
		counter, ok := flowcfg.CfgNodeIR(nodes[start]).CachedOperands().At(0)
		if !ok || !counter.Parsed || counter.Arena == nil {
			after.ClearMutableFacts()
			return
		}
		if floweval.ExpressionHasStateMutation(counter.Arena, counter.Expression) || floweval.ExpressionHasUnsafeCall(counter.Arena, counter.Expression, before) {
			after.ClearMutableFacts()
			return
		}
		fact, ok := forCounterFactName(counter, before)
		if !ok || fact == "" {
			node, valid := counter.Node()
			if !valid || node.Kind != model.ExprArray {
				after.ClearMutableFacts()
				return
			}
			base := flowcertificate.ScopedVariableName(before, flowstate.ReaderIdentifierPolicy(before), counter.Arena.SymbolValue(node.Symbol()))
			if base == "" {
				after.ClearMutableFacts()
				return
			}
			flowstate.InvalidateAbstractArrayFacts(after, flowvalue.AbstractArrayPrefix+base+":")
			return
		}
		node, valid := counter.Node()
		if !valid {
			after.ClearMutableFacts()
			return
		}
		if node.Kind == model.ExprArray {
			base := flowcertificate.ScopedVariableName(before, flowstate.ReaderIdentifierPolicy(before), counter.Arena.SymbolValue(node.Symbol()))
			_, declaredCharacter := flowstate.DeclaredCharacterArrayRank(before, base)
			_, builtinCharacter := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, flowstate.ReaderIdentifierPolicy(before))
			if declaredCharacter || builtinCharacter {
				flowstate.InvalidateAbstractArrayFacts(after, flowvalue.AbstractArrayPrefix+base+":")
			} else {
				flowstate.DeleteAbstractWriteFact(after, fact)
			}
			for i := range int(node.Count) {
				index := counter.Arena.NodeAt(counter.Arena.ArgumentAt(int(node.Left) + i))
				if index.Kind != model.ExprInteger {
					return
				}
			}
		} else {
			flowstate.DeleteAbstractWriteFact(after, fact)
		}
		end, ok := forLineageEnd(nodes, start)
		if !ok || at <= start || at >= end {
			return
		}
		verifier := runtimeFactLineageVerifier{nodes: nodes, effects: effects, invocations: invocations, proof: firstRuntimeProof(proofs)}
		witness := verifier.ForRangeWitness(start, end, fact, before, enclosingForCounters(nodes, start))
		if witness == nil {
			return
		}
		witness.CFG = graph.CFGCertificate{Nodes: runtimeFactLineageNodes(nodes), NamePolicy: flowcfg.CfgNodeIR(nodes[start]).NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(nodes[start]), Profile: verifier.RuntimeProfile(), Authority: verifier.RuntimeCFGAuthority()}
		witness.HeaderNode, witness.NextNode, witness.UseNode = start, end, at
		final, ok := pklineage.ForRangeBreakExitValue(*witness)
		if !ok || !final.Known() {
			return
		}
		value := flowvalue.WithAbstractDependency(flowvalue.Constant(final.Min), flowvalue.AbstractRangeProof, fact)
		after.SetFact(flowstate.NewFactKey(fact), value)
		if first, firstOK := flowcfg.CfgNodeIR(nodes[start]).CachedOperands().At(0); firstOK {
			if firstName, nameOK := forCounterFactName(first, before); nameOK && firstName != fact {
				after.SetFact(flowstate.NewFactKey(firstName), flowvalue.WithAbstractDependency(flowvalue.Constant(final.Min), flowvalue.AbstractRangeProof, firstName))
			}
			if alias := floweval.ForCounterAlias(first, fact, before); alias != "" {
				after.SetFact(flowstate.NewFactKey(alias), flowvalue.WithAbstractDependency(flowvalue.Constant(final.Min), flowvalue.AbstractRangeProof, alias))
			}
		}
	}
}

func (v runtimeFactLineageVerifier) FinalForCounterTrace(at int, state flowstate.Reader, fact string) (pklineage.RuntimeFactLineageTrace, bool) {
	return v.FinalForCounterTraceWithEdges(at, state, fact, nil)
}

func (v runtimeFactLineageVerifier) FinalForCounterTraceWithEdges(at int, state flowstate.Reader, fact string, edges []flowgraph.EdgeSet) (pklineage.RuntimeFactLineageTrace, bool) {
	if at < 0 || at >= len(v.nodes) || state == nil {
		return pklineage.RuntimeFactLineageTrace{}, false
	}
	value, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Known() || !value.IsConstant() {
		return pklineage.RuntimeFactLineageTrace{}, false
	}
	for start := at - 1; start >= 0; start-- {
		if contracts.ExecutionFor(v.nodes[start].Command()).Operation != contracts.OpFor {
			continue
		}
		end, ok := forLineageEnd(v.nodes, start)
		if !ok || at <= end {
			continue
		}
		bodyState := state
		if v.states.Len() > end {
			if candidate, reached := v.states.Reader(end); reached {
				bodyState = candidate
			}
		}
		counter, ok := flowcfg.CfgNodeIR(v.nodes[start]).CachedOperands().At(0)
		if !ok || counter.Name() == "" || !flowstate.ReaderIdentifierPolicy(bodyState).Equal(pkpolicy.NameVariables, counter.Name(), fact) {
			continue
		}
		witness := v.ForRangeWitness(start, end, fact, bodyState, enclosingForCounters(v.nodes, start))
		if witness == nil {
			continue
		}
		witness.UseNode = witness.NextNode
		final := constantKernelValue(value)
		if len(edges) == 0 && at != end+1 {
			continue
		}
		normal, normalOK := pklineage.TraceForRangeExitLineage(*witness, witness.HeaderNode, at, final)
		breakTrace, breakOK := pklineage.TraceForRangeBreakExitLineage(*witness, witness.HeaderNode, at, final)
		normalPath, breakPath, pathOK := v.ForExitPathEvidence(start, end, at, fact, final, edges, witness)
		if !pathOK || normalPath && !normalOK || breakPath && !breakOK {
			continue
		}
		if normalOK && normalPath {
			return normal, true
		}
		if breakOK && breakPath {
			return breakTrace, true
		}
	}
	return pklineage.RuntimeFactLineageTrace{}, false
}

func (v runtimeFactLineageVerifier) ForExitPathEvidence(start, end, at int, fact string, final pkvalue.Value, edges []flowgraph.EdgeSet, witness *pklineage.ForRangeLineageWitness) (bool, bool, bool) {
	if len(edges) == 0 {
		return true, false, at == end+1
	}
	if v.states.Len() == 0 {
		return false, false, false
	}
	pred := make([][]int, len(edges))
	for from, set := range edges {
		for i := 0; i < set.Len(); i++ {
			to := set.At(i)
			if to >= 0 && to < len(pred) {
				pred[to] = append(pred[to], from)
			}
		}
	}
	seen := map[int]bool{}
	var visit func(int) (bool, bool, bool)
	visit = func(node int) (bool, bool, bool) {
		if node == end {
			return true, false, true
		}
		if node < 0 || node >= len(pred) || seen[node] {
			return false, false, false
		}
		seen[node] = true
		defer delete(seen, node)
		normal, broken := false, false
		for _, previous := range pred[node] {
			if _, reached := v.states.Reader(previous); !reached {
				continue
			}
			switch {
			case previous == end:
				normal = true
			case previous == start:
				// The header's skip edge is infeasible for a certified nonempty range.
				continue
			case previous >= start && previous <= end:
				if contracts.ExecutionFor(v.nodes[previous].Command()).Operation != contracts.OpBreak {
					return false, false, false
				}
				previousState, reached := v.states.Reader(previous)
				previousValue, found := previousState.LookupFact(flowstate.NewFactKey(fact))
				if !reached || !found || !previousValue.IsConstant() || !breakInputMatchesFinal(*witness, constantKernelValue(previousValue), final) {
					return false, false, false
				}
				broken = true
			default:
				statement := v.ForRangeLineageStatement(previous, fact)
				if !pklineage.VerifyRuntimeStatementPreservation(pklineage.RuntimeStatementPreservationWitness{
					Source: statement.Source, Fact: fact, Declarations: statement.Declarations, Calls: statement.Calls, FunctionShadowAuthority: statement.FunctionShadowAuthority, RequireFunctionShadowAuthority: statement.RequireFunctionShadowAuthority,
				}).Certified {
					return false, false, false
				}
				childNormal, childBroken, ok := visit(previous)
				if !ok {
					return false, false, false
				}
				normal, broken = normal || childNormal, broken || childBroken
			}
		}
		return normal, broken, normal || broken
	}
	return visit(at)
}

func breakInputMatchesFinal(witness pklineage.ForRangeLineageWitness, input, final pkvalue.Value) bool {
	step, ok := pkexpr.Verify(witness.Step)
	if !ok || !step.Constant() || !input.Known() || !final.Known() {
		return false
	}
	previous, ok := flowir.SubChecked(final.Min, step.Min)
	return ok && input == pkvalue.Constant(previous)
}

func (v runtimeFactLineageVerifier) ForRangeLineageStatement(index int, fact string) pklineage.ForRangeLineageStatement {
	statement := pklineage.ForRangeLineageStatement{Source: v.nodes[index].Text(), SyntaxPolicy: v.RuntimeStatementSyntax(v.nodes[index]), Calls: v.RuntimeFactStatementCalls(v.nodes[index]), StaticCalls: v.RuntimeFactStatementStaticCalls(v.nodes[index], fact)}
	if v.proof != nil {
		statement.FunctionShadowAuthority = v.proof.FunctionShadowAuthority
		statement.RequireFunctionShadowAuthority = v.proof.DeclarationCatalog() != nil
		statement.Declarations = v.RuntimeFactStatementDeclarations(v.nodes[index], flowcfg.CfgNodeIR(v.nodes[index]))
	}
	return statement
}

func constantKernelValue(value flowvalue.Value) pkvalue.Value {
	return pkvalue.Constant(value.Min)
}

func enclosingForStarts(nodes []flowcfg.Node, at int) []int {
	var starts []int
	depth := 0
	if at >= 0 && at < len(nodes) && contracts.ExecutionFor(nodes[at].Command()).Operation == contracts.OpNext {
		depth = 1
	}
	for start := at - 1; start >= 0; start-- {
		switch contracts.ExecutionFor(nodes[start].Command()).Operation {
		case contracts.OpNext:
			depth++
		case contracts.OpFor:
			if depth > 0 {
				depth--
			} else {
				starts = append(starts, start)
			}
		}
	}
	return starts
}

func enclosingForCounters(nodes []flowcfg.Node, start int) []string {
	protected := []string{}
	for _, ancestor := range enclosingForStarts(nodes, start) {
		counter, ok := flowcfg.CfgNodeIR(nodes[ancestor]).CachedOperands().At(0)
		if ok && counter.Name() != "" {
			protected = append(protected, flowir.StateName(flowcfg.CfgNodeIR(nodes[ancestor]).NamePolicy(), pkpolicy.NameVariables, counter.Name()))
		}
	}
	return protected
}

func counterReusedByEnclosingFor(nodes []flowcfg.Node, start int, counterName string, state flowstate.Reader) bool {
	inner, innerOK := flowcfg.CfgNodeIR(nodes[start]).CachedOperands().At(0)
	for _, ancestor := range enclosingForStarts(nodes, start) {
		counter, ok := flowcfg.CfgNodeIR(nodes[ancestor]).CachedOperands().At(0)
		if !ok || counter.Name() == "" {
			continue
		}
		ancestorName := flowir.StateName(flowcfg.CfgNodeIR(nodes[ancestor]).NamePolicy(), pkpolicy.NameVariables, counter.Name())
		if ancestorName == counterName {
			return true
		}
		if innerOK && sameForCounterAlias(inner, counterName, counter, ancestorName, state) {
			return true
		}
	}
	return false
}

func sameForCounterAlias(left flowir.OperandIR, leftName string, right flowir.OperandIR, rightName string, state flowstate.Reader) bool {
	if state == nil {
		return false
	}
	if alias := floweval.ForCounterAlias(left, leftName, state); alias != "" && alias == rightName {
		return true
	}
	return floweval.ForCounterAlias(right, rightName, state) == leftName
}

func matchingForCounter(nodes []flowcfg.Node, next int) (int, string, bool) {
	depth := 0
	for index := next - 1; index >= 0; index-- {
		switch contracts.ExecutionFor(nodes[index].Command()).Operation {
		case contracts.OpNext:
			depth++
		case contracts.OpFor:
			if depth != 0 {
				depth--
				continue
			}
			counter, ok := flowcfg.CfgNodeIR(nodes[index]).CachedOperands().At(0)
			if !ok || counter.Name() == "" {
				return 0, "", false
			}
			return index, flowir.StateName(flowcfg.CfgNodeIR(nodes[index]).NamePolicy(), pkpolicy.NameVariables, counter.Name()), true
		}
	}
	return 0, "", false
}

func forLineageOperandCertificate(ir flowir.Statement, operands flowir.OperandView, index int, state flowstate.Reader) (pkexpr.ExprCertificate, bool) {
	operand, ok := operands.At(index)
	if !ok || !operand.Parsed {
		return pkexpr.ExprCertificate{}, false
	}
	return flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, state)), true
}

func forLineageRangeCertificates(ir flowir.Statement, operands flowir.OperandView, counter flowir.OperandIR, state flowstate.Reader) (pkexpr.ExprCertificate, pkexpr.ExprCertificate, pkexpr.ExprCertificate, bool, bool, bool) {
	startCert, startOK := forLineageOperandCertificate(ir, operands, 1, state)
	if !startOK {
		return pkexpr.ExprCertificate{}, pkexpr.ExprCertificate{}, pkexpr.ExprCertificate{}, false, false, false
	}
	initialized := state
	if start, ok := pkexpr.Verify(startCert); ok && start.Constant() {
		name, nameOK := forCounterFactName(counter, state)
		if nameOK {
			values := map[string]flowvalue.Value{name: flowcertificate.AbstractValueFromKernel(start)}
			if alias := floweval.ForCounterAlias(counter, name, state); alias != "" {
				values[alias] = flowcertificate.AbstractValueFromKernel(start)
			}
			initialized = floweval.OverlayStateReader{Parent: state, Values: values}
		}
	}
	endCert, endOK := forLineageOperandCertificate(ir, operands, 2, initialized)
	stepCert := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}, {
		Kind: pkexpr.ExprInteger, Value: pkvalue.Constant(1), Provenance: pkexpr.LiteralProvenance,
	}}, Root: 1}
	stepOK := true
	if operands.Len() > 3 {
		stepCert, stepOK = forLineageOperandCertificate(ir, operands, 3, initialized)
	}
	return startCert, endCert, stepCert, startOK, endOK, stepOK
}

func forCounterFactName(counter flowir.OperandIR, state flowstate.Reader) (string, bool) {
	node, ok := counter.Node()
	if !ok || state == nil {
		return "", false
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	symbol := counter.Arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprName {
		return flowcertificate.ScopedVariableName(state, policy, symbol), true
	}
	if node.Kind == model.ExprArray {
		return floweval.AbstractArrayNaturalKeyStateID(counter.Arena, node, floweval.Context{Reader: state, NamePolicy: policy})
	}
	return "", false
}
