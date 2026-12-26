package proof

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"slices"
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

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
		if runtimeFactCallPreservationAuthenticated(node, resolved[0], summary, fact, authorities...) {
			return runtimeFactCallPreserves, true
		}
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
		(len(summary.RefParams) == 0 && summary.Certified&flowcall.SummaryCertifiedBranchReturn == 0)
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

func (v runtimeFactLineageVerifier) directAssignmentRuntimeEffect(ir flowir.Statement, fact string) (model.RuntimeEffect, bool) {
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
	if written := runtimeFlowFactTargetFor(ir, target); written != fact {
		if v.proof == nil || v.proof.CfgAuthority == nil || storage.ParseFact(written).Base != storage.ParseFact(fact).Base ||
			!v.proof.CfgAuthority.OrdinaryZeroAlias(flowir.StatementFunctionIdentity(ir), fact, written) {
			return model.RuntimeEffect{}, false
		}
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
	remoteLocal := remote && effect.Operation == model.RuntimeEffectDirectAssignment &&
		(policy.Equal(pkpolicy.NameVariables, local, "LOCAL") || policy.Equal(pkpolicy.NameVariables, local, "ARG") ||
			policy.Equal(pkpolicy.NameVariables, local, "LOCALS") || policy.Equal(pkpolicy.NameVariables, local, "ARGS"))
	if qualified && (flowir.ScopedVariableNameWithOwner(policy, base, owner) != base || remoteLocal) {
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
	if remoteLocal {
		slot, ok := context.CertificateSystemSlotProof(owner, base, model.StatementID(ir.Index()))
		if !ok {
			return pklineage.RuntimeFactWitness{}, false
		}
		witness.SystemSlot, witness.Authority, witness.Profile = &slot, context.CfgAuthority, context.Profile
	}
	switch effect.Operation {
	case model.RuntimeEffectDirectAssignment:
		witness.Kind = pklineage.RuntimeFactDirectAssignment
		if fact != runtimeFlowFactTargetFor(ir, effect.Target) {
			witness.Authority, witness.Profile = context.CfgAuthority, context.Profile
			witness.FunctionIdentity, witness.FunctionOwner = flowir.StatementFunctionIdentity(ir), owner
		}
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
		if node.Command() == "WHILE" || node.Command() == "LOOP" || node.Command() == "SIF" {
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
