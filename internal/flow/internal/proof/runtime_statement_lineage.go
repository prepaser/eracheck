package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"github.com/prepaser/eracheck/internal/model"

	"slices"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (v runtimeFactLineageVerifier) EvaluatedStatementPreserves(at int, node flowcfg.Node, ir flowir.Statement, fact string) bool {
	if v.lineage == nil || v.proof == nil || v.proof.CfgAuthority == nil || !v.proof.CfgAuthority.Valid() ||
		v.withoutStringFacts || len(v.breakSelectorGuard) != 0 || len(v.lineage.activeFacts) != 0 {
		return v.evaluatedStatementPreserves(at, node, ir, fact)
	}
	if !v.cacheableBatchPreservation(node, ir, fact) &&
		(!v.lineage.stable || !node.RawStringAssignment && !contracts.FormattedArguments(node.Command()) && !flowir.PrintFormStringCommand(node.Command())) {
		return v.evaluatedStatementPreserves(at, node, ir, fact)
	}
	catalog := v.proof.CfgAuthority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() {
		return v.evaluatedStatementPreserves(at, node, ir, fact)
	}
	authority := v.proof.CfgAuthority
	identity := flowir.StatementFunctionIdentity(ir)
	cache := v.lineage.fact(fact)
	if cache.preservationAuthority != authority || cache.preservationDigest != authority.SourceDigest() ||
		cache.preservationIdentity != identity || !authority.FunctionAvailability().Compatible(&cache.preservationAvailable) {
		cache.preservingStatements = nil
		cache.preservationAuthority = authority
		cache.preservationDigest = authority.SourceDigest()
		cache.preservationIdentity = identity
		cache.preservationAvailable = *authority.FunctionAvailability()
	}
	if source, found := cache.preservingStatements[at]; found && source == node.Text() {
		return authority.Valid() && authority.Catalog() == catalog
	}
	if !v.evaluatedStatementPreserves(at, node, ir, fact) {
		return false
	}
	if cache.preservingStatements == nil {
		cache.preservingStatements = make(map[int]string)
	}
	cache.preservingStatements[at] = node.Text()
	return true
}

func (v runtimeFactLineageVerifier) cacheableBatchPreservation(node flowcfg.Node, ir flowir.Statement, fact string) bool {
	if node.RawStringAssignment || node.StringMayAlias || ir.UncertainOperands() || len(ir.CachedCallNames()) != 0 ||
		len(v.invocations[node.Location()]) != 0 || flowstate.ClassifyFactFamily(fact) != flowstate.FactScalar ||
		strings.ContainsAny(fact, ":@$") || v.CharacterDataFactAtStatement(ir, fact) {
		return false
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || assignment.Value.Parsed || !assignment.Target.Parsed {
		return false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return false
	}
	for _, selector := range assignment.Target.Arena.ArgSpan(target.Left, target.Count) {
		kind := assignment.Target.Arena.NodeAt(selector).Kind
		if kind != model.ExprName && kind != model.ExprInteger {
			return false
		}
	}
	for _, r := range assignment.Value.Source() {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '_' || r == ',' || r == '+' || r == '-' || r == ' ' || r == '\t' {
			continue
		}
		return false
	}
	return true
}

func (v runtimeFactLineageVerifier) evaluatedStatementPreserves(at int, node flowcfg.Node, ir flowir.Statement, fact string) bool {
	if (node.Command() == "TWAIT" || flowir.PrintValueCommand(node.Command()) || contracts.FormattedArguments(node.Command()) || flowir.PrintFormStringCommand(node.Command()) || floweval.StatementHasFormattedMutation(ir)) && v.proof != nil && v.proof.CfgAuthority != nil {
		cfg := pklineage.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
			SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
		witness := v.RuntimeFactStatementPreserveTransition(at, node, ir, fact)
		if pklineage.VerifyRuntimeStatementPreservationWithCFG(witness, cfg).Certified {
			return true
		}
	}
	if v.BuiltinNoOutputPreserves(at, node, ir, fact) {
		return true
	}
	if (node.Command() == "SELECTCASE" || node.Command() == "CASE") && floweval.StatementHasStateMutation(ir) {
		if v.proof == nil || v.proof.CfgAuthority == nil {
			return false
		}
		cfg := pklineage.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy,
			SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
		return pklineage.VerifyRuntimeStatementPreservationWithCFG(v.RuntimeFactStatementPreserveTransition(at, node, ir, fact), cfg).Certified
	}
	// Named array writes must also authenticate the bare element-zero alias.
	if node.Command() == "ARRAYCOPY" {
		return pklineage.VerifyRuntimeStatementPreservation(
			v.RuntimeFactStatementPreserveTransition(at, node, ir, fact),
		).Certified
	}
	if slices.Contains(ir.CachedCallNames(), "MAP_GETKEYS") {
		return pklineage.VerifyRuntimeStatementPreservation(v.RuntimeFactStatementPreserveTransition(at, node, ir, fact)).Certified
	}
	if node.RawStringAssignment {
		return v.VerifyStatementMutationPreservation(at, node, ir, fact)
	}
	if !pklineage.RuntimeStatementEvaluatesSource(v.proof.Source(ir)) {
		if v.lineage != nil && flowstate.ClassifyFactFamily(fact) == flowstate.FactScalar && !strings.ContainsAny(fact, ":@$") &&
			!v.CharacterDataFactAtStatement(ir, fact) && v.lineage.mutations[at].PreservesScalar(fact) {
			return true
		}
		if mutation, ok := v.RuntimeFactMutationPreserveTransition(at, ir, fact); ok {
			if len(ir.CachedCallNames()) == 0 {
				if v.lineage != nil && flowstate.ClassifyFactFamily(fact) == flowstate.FactScalar && !strings.ContainsAny(fact, ":@$") {
					if proof, ok := pklineage.CertifyRuntimeScalarMutationPreservation(mutation); ok {
						if v.lineage.mutations == nil {
							v.lineage.mutations = make(map[int]pklineage.RuntimeFactMutationPreservation)
						}
						v.lineage.mutations[at] = proof
						return proof.PreservesScalar(fact)
					}
				}
				return pklineage.VerifyRuntimeFactMutationPreservation(mutation)
			}
			if (requiresStatementCallProof(node) || v.hasUnavailableBuiltin(at, ir)) && !v.SkippedXMLGetMutation(at, ir) {
				return v.VerifyStatementMutationPreservation(at, node, ir, fact)
			}
			return pklineage.VerifyRuntimeFactMutationTargetPreservation(mutation)
		}
		if !v.StatementHasRefInvocation(node) {
			if requiresStatementCallProof(node) {
				return v.VerifyStatementMutationPreservation(at, node, ir, fact)
			}
			return true
		}
	}
	return pklineage.VerifyRuntimeStatementPreservation(v.RuntimeFactStatementPreserveTransition(at, node, ir, fact)).Certified
}

func (v runtimeFactLineageVerifier) RuntimeFactUnrelatedTransition(
	index int,
	node flowcfg.Node,
	ir flowir.Statement,
	fact string,
) (pklineage.RuntimeFactTransition, bool) {
	if v.BuiltinNoOutputPreserves(index, node, ir, fact) {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if node.Command() == "BREAK" || node.Command() == "FOR" || node.Command() == "NEXT" || node.Command() == "TWAIT" {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if slices.Contains(ir.CachedCallNames(), "MAP_GETKEYS") {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if node.RawStringAssignment {
		witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
		return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
	}
	if witness, ok := v.RuntimeFactMutationPreserveTransition(index, ir, fact); ok && !v.StatementHasRefInvocation(node) {
		if len(ir.CachedCallNames()) != 0 && (requiresStatementCallProof(node) || v.hasUnavailableBuiltin(index, ir)) && !v.SkippedXMLGetMutation(index, ir) {
			statement := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
			return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &statement}, true
		}
		return pklineage.RuntimeFactTransition{Node: index, PreserveMutation: &witness}, true
	}
	if runtimeFactStructuralPreserve(node, v.invocations) {
		return pklineage.RuntimeFactTransition{Node: index, Preserve: true}, true
	}
	witness := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
	return pklineage.RuntimeFactTransition{Node: index, PreserveStatement: &witness}, true
}

func (v runtimeFactLineageVerifier) BuiltinNoOutputPreserves(at int, node flowcfg.Node, ir flowir.Statement, fact string) bool {
	if v.proof == nil || v.proof.CfgAuthority == nil || at < 0 || at >= len(v.nodes) {
		return false
	}
	calls := ir.CachedCallNames()
	if len(calls) != 1 || !v.proof.NamePolicy.Equal(pkpolicy.NameFunctions, calls[0], "ENUMFUNCBEGINSWITH") && !v.proof.NamePolicy.Equal(pkpolicy.NameFunctions, calls[0], "DT_SELECT") {
		return false
	}
	cfg := pklineage.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority}
	witness := v.RuntimeFactStatementPreserveTransition(at, node, ir, fact)
	return pklineage.VerifyRuntimeStatementPreservationWithCFG(witness, cfg).Certified
}

func statementMayMutate(node flowcfg.Node) bool {
	ir := flowcfg.CfgNodeIR(node)
	if floweval.StatementHasStateMutation(ir) {
		return true
	}
	_, assignment := ir.CachedAssignment()
	_, increment := ir.CachedIncrement()
	if (assignment || increment != 0) && pklineage.RuntimeAssignmentMayMutate(node.Text(), ir.NamePolicy(), flowcfg.CfgNodeSyntaxPolicy(node)) {
		return true
	}
	for _, operand := range flowcfg.CfgNodeEvaluatedOperands(node, true) {
		if !operand.Parsed {
			if strings.TrimSpace(operand.Source()) != "" {
				if flowir.IsFormCall(node.Command()) && pklineage.RuntimeSimpleFormCall(node.Text(), ir.NamePolicy(), flowcfg.CfgNodeSyntaxPolicy(node)) {
					continue
				}
				return true
			}
			continue
		}
		if floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
			return true
		}
	}
	return false
}

func (v runtimeFactLineageVerifier) hasUnavailableBuiltin(at int, ir flowir.Statement) bool {
	state, reached := v.states.Reader(at)
	if !reached {
		return true
	}
	for _, name := range ir.CachedCallNames() {
		if _, known := flowir.BuiltinSpecForPolicy(ir.NamePolicy(), name); known && !floweval.BuiltinAvailableInState(name, state) {
			return true
		}
	}
	return false
}

func requiresStatementCallProof(node flowcfg.Node) bool {
	ir := flowcfg.CfgNodeIR(node)
	if increment, delta := ir.CachedIncrement(); delta != 0 && increment.Parsed && !pklineage.RuntimeAssignmentMayMutate(node.Text(), ir.NamePolicy(), flowcfg.CfgNodeSyntaxPolicy(node)) {
		return false
	}
	return statementMayMutate(node)
}

func (v runtimeFactLineageVerifier) SkippedXMLGetMutation(at int, ir flowir.Statement) bool {
	state, reached := v.states.Reader(at)
	if !reached || v.proof == nil || v.proof.Profile != pkexpr.EngineEmueraEM {
		return false
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || floweval.ExpressionHasStateMutation(assignment.Target.Arena, assignment.Target.Expression) || !assignment.Value.Parsed {
		return false
	}
	arena := assignment.Value.Arena
	node := arena.NodeAt(assignment.Value.Expression)
	if node.Kind != model.ExprCall || node.Count == 0 {
		return false
	}
	name := flowir.FunctionReferenceName(v.proof.NamePolicy, arena.SymbolValue(node.Symbol()))
	if name != "XML_GET" && name != "XML_GET_BYNAME" {
		return false
	}
	shadow := v.proof.FunctionShadowAuthority
	if shadow == nil || !shadow.ValidFor(v.proof.NamePolicy) || shadow.Shadows(name, v.proof.NamePolicy) {
		return false
	}
	first := arena.ArgumentAt(int(node.Left))
	kind := arena.NodeAt(first).Kind
	if kind != model.ExprInteger && (kind != model.ExprString || name != "XML_GET_BYNAME") {
		return false
	}
	value := floweval.EvalAbstractID(arena, first, nil)
	resource, known := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, value, v.proof.Profile)
	if !known {
		return false
	}
	present, known := state.LookupFact(flowstate.NewFactKey(resource))
	return known && present.IsConstant() && present.Min == 0 && v.VerifyResourceOrigin(at, resource, present)
}

func (v runtimeFactLineageVerifier) VerifyStatementMutationPreservation(
	at int,
	node flowcfg.Node,
	ir flowir.Statement,
	fact string,
) bool {
	return pklineage.VerifyRuntimeStatementPreservation(
		v.RuntimeFactStatementPreserveTransition(at, node, ir, fact),
	).Certified
}

func (v runtimeFactLineageVerifier) StatementHasRefInvocation(node flowcfg.Node) bool {
	for _, invocation := range v.invocations[node.Location()] {
		summary := v.effects[invocation.Target]
		if slices.Contains(summary.ReturnRefs, true) || summary.Certified&flowcall.SummaryCertifiedBranchReturn != 0 && (pksummary.SummaryCallCapability{Capability: summary.Capability, Revision: summary.SourceRevision, Debug: summary.Capability.Debug()}).HasRefParameters() {
			return true
		}
	}
	return false
}

func runtimeFactStructuralPreserve(node flowcfg.Node, invocations map[flowir.Location][]flowcall.SummaryInvocation) bool {
	if len(invocations[node.Location()]) != 0 || statementMayMutate(node) || pklineage.RuntimeStatementEvaluatesSource(node.Text()) {
		return false
	}
	switch node.Command() {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "CASEELSE", "ENDSELECT", "CATCH", "ENDCATCH":
		return true
	default:
		return false
	}
}

func (v runtimeFactLineageVerifier) RuntimeFactStatementPreserveTransition(
	at int,
	node flowcfg.Node,
	ir flowir.Statement,
	fact string,
) pklineage.RuntimeStatementPreservationWitness {
	witness := pklineage.RuntimeStatementPreservationWitness{
		Source: v.proof.Source(ir), SourceNode: at, Fact: fact, FunctionOwner: flowir.StatementFunctionOwner(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile,
		Declarations: v.RuntimeFactStatementDeclarations(node, ir),
		Calls:        v.RuntimeFactStatementCalls(node),
	}
	if state, reached := v.states.Reader(at); reached {
		if target, ok := floweval.DeferredColumnNamesSelectorTarget(ir, state); ok {
			effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: floweval.ClassifyActual(target)}
			witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(effect)...)
		}
	}
	if node.RawStringAssignment || slices.Contains(ir.CachedCallNames(), "MAP_GETKEYS") || nestedPrintIncrementTarget(node, fact, v.proof.NamePolicy) || floweval.StatementHasFormattedMutation(ir) {
		factBase := fact
		if base, _, ok := floweval.SplitArrayFactTarget(fact); ok {
			factBase = base
		}
		found := false
		for _, declaration := range witness.Declarations {
			if v.proof.NamePolicy.Equal(pkpolicy.NameVariables, declaration.Name, factBase) {
				found = true
				break
			}
		}
		if !found {
			witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: factBase}})...)
		}
	}
	witness.FunctionShadowAuthority = v.proof.FunctionShadowAuthority
	witness.RequireFunctionShadowAuthority = v.proof.DeclarationCatalog() != nil
	if node.Command() == "BREAK" || node.Command() == "FOR" || node.Command() == "NEXT" {
		witness.BreakSelectors = v.breakSelectorLineages(at, fact)
	}
	v.AttachRuntimeStringFacts(node, ir, &witness)
	_ = v.AttachRuntimeCharacterSelector(at, fact, &witness)
	return witness
}

func (v runtimeFactLineageVerifier) breakSelectorLineages(at int, fact string) []pklineage.RuntimeFactLineageWitness {
	start := flowcfg.EnclosingLoopStart(v.nodes, at)
	if at >= 0 && at < len(v.nodes) && v.nodes[at].Command() == "FOR" {
		start = at
	}
	if start < 0 || v.nodes[start].Command() != "FOR" {
		return nil
	}
	counter, ok := flowcfg.CfgNodeIR(v.nodes[start]).CachedOperands().At(0)
	if !ok || !counter.Parsed || counter.Arena == nil {
		return nil
	}
	node, ok := counter.Node()
	if !ok || node.Kind != model.ExprArray {
		return nil
	}
	state, ok := v.states.Reader(at)
	if !ok {
		return nil
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	base := flowcertificate.ScopedVariableName(state, policy, counter.Arena.SymbolValue(node.Symbol()))
	factBase, _, array := floweval.SplitArrayFactTarget(fact)
	if !array {
		factBase = fact
	}
	if base == "" || !policy.Equal(pkpolicy.NameVariables, base, factBase) {
		return nil
	}
	var result []pklineage.RuntimeFactLineageWitness
	for i := range int(node.Count) {
		id := counter.Arena.ArgumentAt(int(node.Left) + i)
		index := counter.Arena.NodeAt(id)
		if index.Kind != model.ExprName {
			continue
		}
		name := flowcertificate.ScopedVariableName(state, policy, counter.Arena.SymbolValue(index.Symbol()))
		if name == "" || policy.Equal(pkpolicy.NameVariables, name, factBase) {
			continue
		}
		value, found := flowstate.LookupAbstractWriteFact(state, name)
		if !found || !value.IsConstant() || value.Min < 0 {
			continue
		}
		if v.breakSelectorGuard == nil {
			v.breakSelectorGuard = make(map[string]bool)
		}
		if v.breakSelectorGuard[name] {
			continue
		}
		v.breakSelectorGuard[name] = true
		witness, valid := v.RuntimeFactLineageWitness(at, name, value)
		delete(v.breakSelectorGuard, name)
		if valid {
			result = append(result, witness)
		}
	}
	return result
}

func (v runtimeFactLineageVerifier) RuntimeFactStatementDeclarations(node flowcfg.Node, ir flowir.Statement) []pklineage.MutationDeclaration {
	statement := model.StatementID(ir.Index())
	var declarations []pklineage.MutationDeclaration
	seen := map[string]bool{}
	appendTarget := func(target model.ActualOperand) {
		if target.Name == "" || seen[target.Name] {
			return
		}
		seen[target.Name] = true
		effect := model.RuntimeEffect{Statement: statement, Target: target}
		declarations = append(declarations, v.proof.Evidence.Declarations(effect)...)
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		appendTarget(floweval.ClassifyActual(assignment.Target))
		appendNamedReadDeclarations(assignment.Value.Arena, assignment.Value.Expression, appendTarget, v.proof.NamePolicy, v.proof.SyntaxPolicy)
	} else if increment, _ := ir.CachedIncrement(); increment.Parsed {
		appendTarget(floweval.ClassifyActual(increment))
	}
	ir.CachedOperands().Each(func(operand flowir.OperandIR) bool {
		appendTarget(floweval.ClassifyActual(operand))
		if ir.Statement().Command == "ARRAYCOPY" {
			if actual, _, ok := floweval.NamedVariableReadTarget(operand.Source(), v.proof.NamePolicy, v.proof.SyntaxPolicy); ok {
				appendTarget(actual)
			}
		}
		appendNamedReadDeclarations(operand.Arena, operand.Expression, appendTarget, v.proof.NamePolicy, v.proof.SyntaxPolicy)
		return true
	})
	if node.Scratch != nil {
		for _, operand := range flowcfg.CfgNodeEvaluatedOperands(node, true) {
			appendNamedReadDeclarations(operand.Arena, operand.Expression, appendTarget, v.proof.NamePolicy, v.proof.SyntaxPolicy)
		}
	}
	for _, key := range v.proof.StatementEffects(statement) {
		appendTarget(v.proof.Effects[key].Target)
	}
	return declarations
}

func appendNamedReadDeclarations(arena *flowir.Arena, id model.ExprID, appendTarget func(model.ActualOperand), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall && flowir.FunctionReferenceName(policy, arena.SymbolValue(node.Symbol())) == "MAP_GETKEYS" && node.Count == 3 {
		argument := arena.NodeAt(arena.ArgumentAt(int(node.Left) + 1))
		if argument.Kind == model.ExprName {
			name := flowir.ScopedVariableNameWithOwner(policy, arena.SymbolValue(argument.Symbol()), "")
			if name != "" {
				appendTarget(model.ActualOperand{Kind: model.ActualName, Name: name})
			}
		}
	}
	if node.Kind == model.ExprArray {
		name := flowir.ScopedVariableNameWithOwner(policy, arena.SymbolValue(node.Symbol()), "")
		if name != "" {
			appendTarget(model.ActualOperand{Kind: model.ActualWholeArray, Name: name, Exact: true})
		}
	}
	if runtimeNamedVariableReadCall(arena, node) && node.Count == 1 {
		if actual, _, ok := floweval.NamedVariableReadTarget(flowir.ExpressionSourceID(arena, arena.ArgumentAt(int(node.Left))), policy, syntax); ok {
			appendTarget(actual)
		}
	}
	visit := func(child model.ExprID) { appendNamedReadDeclarations(arena, child, appendTarget, policy, syntax) }
	switch node.Kind {
	case model.ExprUnary:
		visit(node.Left)
	case model.ExprBinary:
		visit(node.Left)
		visit(node.Right)
	case model.ExprConditional:
		visit(node.Left)
		visit(node.Right)
		visit(node.Third)
	case model.ExprCall, model.ExprArray:
		for i := range int(node.Count) {
			visit(arena.ArgumentAt(int(node.Left) + i))
		}
	}
}
