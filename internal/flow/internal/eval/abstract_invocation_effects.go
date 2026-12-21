package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

// ApplyInvocationEffects applies the same source-checked invocation sequence to every state backend.
func ApplyInvocationEffects(ir flowir.Statement, state flowstate.Editor, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities, invocationsPrepared, preparedHadInvocations bool, syntax pkpolicy.SyntaxPolicy) bool {
	if len(invocations) == 1 && len(invocations[0].Alternatives) != 0 {
		return applyFormChoices(ir, state, effects, invocations[0], runtime)
	}
	hadInvocations := len(invocations) != 0
	if invocationsPrepared {
		hadInvocations = preparedHadInvocations
	} else {
		invocations = EvaluatedSummaryInvocations(ir, invocations)
	}
	if len(invocations) == 0 {
		return hadInvocations
	}
	if !abstractInvocationsComplete(effects, invocations) {
		return false
	}
	if runtime != nil && len(invocations) == 1 && effects[invocations[0].Target].Capability.HasGuardedCalls() {
		if site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocations[0], syntax); ok {
			site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
			site.BindProfile()
			if guard := application.GraphicsReturnGuard(site); guard.Fact != "" {
				if v, known := state.LookupFact(flowstate.NewFactKey(guard.Fact)); known && v.IsConstant() && v.Min == 0 {
					return true
				}
			}
		}
	}
	if !evaluatedSourceBuiltinCallsPreserve(ir.Statement(), state) {
		state.ClearMutableFacts()
	}
	for _, invocation := range invocations {
		evaluation := InvocationEvaluation(ir, invocation, invocations, state, effects)
		if evaluation == pkexpr.ArgumentSkipped {
			continue
		}
		if invocation.BuiltinEffect != 0 {
			if evaluation != pkexpr.ArgumentMustEvaluate {
				ClearBuiltinInvocationStateForIR(ir, state, invocation, runtime)
			} else {
				TransferBuiltinInvocationState(ir, state, invocation, runtime)
			}
			continue
		}
		summary := effects[invocation.Target]
		if evaluation != pkexpr.ArgumentMustEvaluate {
			summary.CertifiedPost = flowcall.PostValueCertification{}
			summary.CharacterCount = nil
		}
		ApplyStaticPrivateCallState(ir, state, summary, invocation, evaluation == pkexpr.ArgumentMustEvaluate, runtime)
		ApplyFunctionEffectStateForIR(ir, state, summary, invocation,
			flowcertificate.RuntimeFactAuthenticatedCallIR(ir, ir.Statement().Command, invocation, syntax), runtime)
		ApplyStaticPrivateCallPost(ir, state, summary, invocation, evaluation == pkexpr.ArgumentMustEvaluate, runtime)
		if len(invocations) == 1 {
			applyCertifiedCharacterCountPost(state, ir, summary, invocation, syntax)
		}
	}
	return true
}

func evaluatedSourceBuiltinCallsPreserve(st flowir.SyntaxStatement, values flowstate.Reader) bool {
	policy := flowstate.ReaderIdentifierPolicy(values)
	if strings.Contains(st.Text, `@"`) || strings.Contains(st.Text, `\@`) {
		if !formattedSourceEffectsPreserve(st.Text, policy, values) {
			return false
		}
	}
	for _, name := range ExpressionEffectCalls(st) {
		spec, ok := flowir.BuiltinSpecForPolicy(policy, name)
		if !ok || flowcertificate.AbstractBuiltinShadowed(values, name) || !spec.SummaryPolicy().EvaluatesSource {
			continue
		}
		if !evaluatedBuiltinCallsPreserve(st, name, policy, values) {
			return false
		}
	}
	return true
}

func formattedSourceEffectsPreserve(source string, policy pkpolicy.NamePolicy, values flowstate.Reader) bool {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	for _, fragment := range FormattedExpressionEffectSources(source) {
		expression := flowir.NewOperandIRIn(arena, fragment)
		if !expression.Parsed || ExpressionHasStateMutation(expression.Arena, expression.Expression) {
			return false
		}
		for _, target := range expressionCallNames(fragment) {
			if flowcertificate.AbstractBuiltinShadowed(values, target) {
				return false
			}
			spec, ok := flowir.BuiltinSpecForPolicy(policy, target)
			if !ok || !spec.SummaryPolicy().ArgumentsOnly() {
				return false
			}
		}
	}
	return true
}

func TransferBuiltinInvocationState(ir flowir.Statement, state flowstate.Editor, invocation flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if args, ok := summaryInvocationOperandsAt(ir, invocation); ok {
		command := flowir.Key(invocation.Target)
		var runtime *flowcertificate.SourceAuthorities
		if len(proofs) != 0 {
			runtime = proofs[0]
		}
		if _, authenticated := SummaryInvocationOccurrenceAt(ir, invocation); authenticated && ApplyOutputBuiltinEffectsWithProof(command, args.Slice(), state, runtime, model.StatementID(ir.Index())) {
			return
		}
		if LegacyWinAPIGraphicsGuard(command, state) {
			state.ClearMutableFacts()
			state.DeleteFact(flowstate.NewFactKey("RESULT"))
			return
		}
		if builtinPreconditionRelevant(command) {
			values := make([]flowvalue.Value, 0, args.Len())
			args.Each(func(operand flowir.OperandIR) bool {
				if !operand.Parsed {
					values = append(values, flowvalue.Unknown())
				} else {
					values = append(values, EvalAbstractReaderID(operand.Arena, operand.Expression, state))
				}
				return true
			})
			if definitelyInvalidBuiltinCall(command, values, state) || builtinMatrixResultNeedsProof(command, values, state) {
				state.ClearMutableFacts()
				state.DeleteFact(flowstate.NewFactKey("RESULT"))
				return
			}
		}
		if family, _ := ResourceOperation(command); family != contracts.BuiltinResourceNone {
			if result, valid := transferResourceOperandViewReader(command, args, state); valid {
				applyResourceTransitionView(command, args, state, result)
				return
			}
		}
	}
	ClearBuiltinInvocationStateForIR(ir, state, invocation, proofs...)
}

// evaluatedSummaryInvocations removes only nested calls proven unreachable by
// literal short-circuit/conditional evaluation. Direct calls and calls whose
// source identity cannot be authenticated remain conservative.
func EvaluatedSummaryInvocations(ir flowir.Statement, invocations []flowcall.SummaryInvocation) []flowcall.SummaryInvocation {
	if len(invocations) == 0 {
		return invocations
	}
	live, dead, parsed := SummaryStatementCallOccurrences(ir, summaryInvocationUserFunctions(invocations))
	if !parsed || len(dead) == 0 {
		return invocations
	}
	filtered := make([]flowcall.SummaryInvocation, 0, len(invocations))
	for _, invocation := range invocations {
		if invocation.Site == 0 && (flowir.IsStaticCall(ir.Statement().Command) || flowir.IsFormCall(ir.Statement().Command)) {
			filtered = append(filtered, invocation)
			continue
		}
		occurrence, known := SummaryInvocationOccurrenceAt(ir, invocation)
		if !known || !dead[occurrence] || live[occurrence] {
			filtered = append(filtered, invocation)
		}
	}
	return filtered
}

func clearBuiltinInvocationState(out flowvalue.Env, invocation flowcall.SummaryInvocation) {
	ClearBuiltinInvocationStateView(MapStateAccess(out), invocation)
}

func ClearBuiltinInvocationStateView(out flowstate.Editor, invocation flowcall.SummaryInvocation) {
	if flowir.Key(invocation.Target) == "MAP_GETKEYS" {
		clearMapKeyInvocationState(out, invocation, false)
		return
	}
	if flowir.Key(invocation.Target) == "HTML_SUBSTRING" && invocation.BuiltinTransfer == contracts.BuiltinTransferResults {
		clearAbstractVariableState(out, "RESULTS")
		return
	}
	clearEffectStateView(out, invocation.BuiltinEffect)
}

func ClearBuiltinInvocationStateForIR(ir flowir.Statement, out flowstate.Editor, invocation flowcall.SummaryInvocation, proofs ...*flowcertificate.SourceAuthorities) {
	if args, ok := summaryInvocationOperandsAt(ir, invocation); ok {
		var runtime *flowcertificate.SourceAuthorities
		if len(proofs) != 0 {
			runtime = proofs[0]
		}
		if _, authenticated := SummaryInvocationOccurrenceAt(ir, invocation); authenticated {
			if outputBuiltinEffectProof(invocation.Target, Context{RuntimeProof: runtime, Statement: model.StatementID(ir.Index())}) == pklineage.BuiltinOutputNoWrite {
				return
			}
			if ApplyOutputBuiltinEffects(invocation.Target, args.Slice(), out) {
				return
			}
		}
	}
	if flowir.Key(invocation.Target) == "MAP_GETKEYS" {
		args, ok := summaryInvocationOperandsAt(ir, invocation)
		_, authenticated := SummaryInvocationOccurrenceAt(ir, invocation)
		clearMapKeyInvocationState(out, invocation, ok && authenticated && distinctMapArrayTarget(ir, args))
		return
	}
	ClearBuiltinInvocationStateView(out, invocation)
}

func distinctMapArrayTarget(ir flowir.Statement, args flowir.OperandView) bool {
	arg, ok := args.At(1)
	if !ok || !arg.Parsed {
		return false
	}
	node, ok := arg.Node()
	if !ok || (node.Kind != model.ExprName && node.Kind != model.ExprArray) {
		return false
	}
	return ir.HasDistinctLocalStringArray(arg.Arena.SymbolValue(node.Symbol()))
}

func clearMapKeyOutputsForContext(c abstractBuiltinTransferContext) {
	count := c.args.Len()
	flag := flowvalue.Unknown()
	if count >= 2 {
		flag = c.Value(count - 1)
	}
	clearAbstractVariableState(c.out, "RESULTS")
	if count < 2 {
		return
	}
	if flag.IsConstant() && flag.Min == 0 {
		return
	}
	if count == 2 {
		clearAbstractVariableState(c.out, "RESULT")
		return
	}
	clearAbstractVariableState(c.out, "RESULT")
	if !distinctMapArrayTarget(c.statement, c.args) {
		invalidateUnknownMapArrayOutputs(c.out)
		return
	}
	target, prefix, ok := c.Target(1)
	switch {
	case prefix != "":
		flowstate.InvalidateAbstractArrayFacts(c.out, prefix)
	case ok:
		clearAbstractVariableState(c.out, target)
	default:
		invalidateUnknownMapArrayOutputs(c.out)
	}
}

func clearMapKeyInvocationState(out flowstate.Editor, invocation flowcall.SummaryInvocation, distinct bool) {
	count := len(invocation.Args)
	if count < 2 {
		return
	}
	flag, err := strconv.ParseInt(strings.TrimSpace(invocation.Args[count-1]), 10, 64)
	if err == nil && flag == 0 {
		return
	}
	if count == 2 {
		clearAbstractVariableState(out, "RESULTS")
		clearAbstractVariableState(out, "RESULT")
		return
	}
	clearAbstractVariableState(out, "RESULT")
	if !distinct {
		invalidateUnknownMapArrayOutputs(out)
		return
	}
	policy := flowstate.ReaderIdentifierPolicy(out)
	target, ok := pklineage.CanonicalNamedVariableTarget(strings.TrimSpace(invocation.Args[1]), policy)
	if ok && target != "" {
		base, _, _ := strings.Cut(target, ":")
		clearAbstractVariableState(out, flowcertificate.ScopedVariableName(out, policy, base))
		return
	}
	invalidateUnknownMapArrayOutputs(out)
}

func invalidateUnknownMapArrayOutputs(out flowstate.Editor) {
	bases := map[string]bool{}
	var stringFacts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if fact.Family == flowstate.FactScalar && value.Kind == flowvalue.StringValue {
			stringFacts = append(stringFacts, fact)
			return true
		}
		if !strings.HasPrefix(fact.Name, flowvalue.AbstractArrayPrefix) {
			return true
		}
		name := strings.TrimPrefix(fact.Name, flowvalue.AbstractArrayPrefix)
		base, _, ok := strings.Cut(name, ":")
		if ok && base != "" {
			bases[base] = true
		}
		return true
	})
	out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix)
	// RESULTS is a writable string-array alias even though it has an engine
	// fact family rather than the ordinary array family.
	clearAbstractVariableState(out, "RESULTS")
	for base := range bases {
		out.DeleteFact(flowstate.NewFactKey(base))
	}
	for _, fact := range stringFacts {
		out.DeleteFact(fact)
	}
}

func applyCertifiedCharacterCountPost(out flowstate.Editor, ir flowir.Statement, summary flowcall.Summary, invocation flowcall.SummaryInvocation, syntax pkpolicy.SyntaxPolicy) {
	count := flowcall.SummaryCharacterCountValue(summary)
	if !invocationAllowsCertifiedPost(flowir.Key(ir.Statement().Command), summary, invocation) || invocation.Tail || summary.Certified&flowcall.SummaryCertifiedCharacterCount == 0 ||
		!count.IsConstant() || count.Min < 0 ||
		!flowcertificate.RuntimeFactAuthenticatedCallIR(ir, ir.Statement().Command, invocation, syntax) {
		return
	}
	out.SetFact(flowstate.NewFactKey("CHARANUM"), certifiedPostAbstractValue(count, "CHARANUM"))
}

func ExactPostInvocation(invocations []flowcall.SummaryInvocation) bool {
	return len(invocations) == 1 && invocations[0].Target != "" && !invocations[0].Optional
}

func abstractInvocationsComplete(effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation) bool {
	for _, invocation := range invocations {
		if invocation.BuiltinEffect == 0 {
			if _, ok := effects[invocation.Target]; !ok {
				return false
			}
		}
	}
	return true
}

func invalidatesAbstractCalls(st flowir.SyntaxStatement, state flowstate.Reader, callNames []string, cached bool) bool {
	if cached && !strings.Contains(st.Text, `\@`) && !pklineage.RuntimeStatementEvaluatesSource(st.Text) {
		return InvalidatesAbstractCallsReader(st, state, callNames)
	}
	return InvalidatesAbstractCallsReader(st, state)
}

func applyFunctionEffect(out flowvalue.Env, summary flowcall.Summary, invocation flowcall.SummaryInvocation) {
	applyFunctionEffectStateWithCallSite(MapStateAccess(out), summary, invocation, false)
}

func applyFunctionEffectState(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
) {
	applyFunctionEffectStateWithCallSite(out, summary, invocation, false)
}

func applyFunctionEffectStateWithCallSite(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
) {
	applyFunctionEffectStateWithCommand(out, summary, invocation, callSiteAuthenticated, "")
}

func ApplyFunctionEffectStateForIR(
	ir flowir.Statement,
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
	runtimes ...*flowcertificate.SourceAuthorities,
) {
	var name string
	var previous flowvalue.Value
	var condition flowvalue.Value
	var conditional bool
	if len(runtimes) > 0 && runtimes[0] != nil && runtimes[0].CfgAuthority != nil && summary.Capability != nil &&
		len(summary.Globals) == 1 && !invocation.Optional && !invocation.Tail {
		for candidate := range summary.Globals {
			name = candidate
		}
		previous, _ = flowstate.LookupAbstractWriteFact(out, name)
		if strings.Contains(ir.Statement().Text, `\@`) {
			runtime := runtimes[0]
			site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
			if ok {
				site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
				site.BindProfile()
				if predicate, _, ok := pklineage.ConditionalFormattedCall(site); ok {
					condition, conditional = out.LookupFact(flowstate.NewFactKey(predicate))
				}
			}
		}
	}
	applyFunctionEffectStateWithCommand(out, summary, invocation, callSiteAuthenticated, flowir.Key(ir.Statement().Command))
	if name == "" || !previous.IsConstant() {
		return
	}
	runtime := runtimes[0]
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, ir.Statement().Command, invocation, runtime.SyntaxPolicy)
	if !ok {
		return
	}
	site.Authority, site.Profile = runtime.CfgAuthority, runtime.Profile
	site.BindProfile()
	value, ok := pklineage.GlobalIncrementCallPost(site, summary.Capability, summary.SourceRevision, name, flowcertificate.KernelProofValue(previous))
	if !ok && conditional && condition.IsConstant() {
		value, ok = pklineage.TentativeGlobalIncrementCallPostConditional(site, summary.Capability, summary.SourceRevision, name, flowcertificate.KernelProofValue(previous), flowcertificate.KernelProofValue(condition))
	}
	if ok {
		flowstate.SetAbstractWriteFact(out, name, certifiedPostAbstractValue(flowvalue.Constant(value.Min), name))
	}
}

func applyFunctionEffectStateWithCommand(
	out flowstate.Editor,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	callSiteAuthenticated bool,
	command string,
) {
	preCallTarget := currentAbstractTargetSelector(out)
	preCallTarget.changed = summaryInvalidatesTarget(summary) || invocationWritesTarget(out, summary, invocation)
	writesCertified := flowcall.AbstractWritesCertified(summary)
	writeMask := summary.UnknownWrites
	if !writesCertified {
		writeMask |= flowcall.UnknownWriteAll
	}
	clearUnknownWriteStateView(out, writeMask)
	if !writesCertified {
		effects := summary.Effects | summary.UnknownEffects | contracts.EffectAll
		clearEffectStateView(out, effects)
		return
	}
	// A qualified LOCAL/ARG write can target the caller's frame. Its
	// declaration is not representable as an ordinary global summary, so
	// discard writable facts before applying independently certified posts.
	if flowcertificate.SummaryHasQualifiedLocalWrite(summary) {
		clearWritableValueFacts(out)
	}
	if preCallTarget.changed {
		clearAbstractVariableState(out, "TARGET")
		clearCharacterImplicitFacts(out)
	}
	clearFunctionEffects(out, summary)
	invalidateGlobalFunctionEffects(out, summary, preCallTarget)
	refs, ok := invalidateReferenceFunctionEffects(out, summary, invocation, preCallTarget)
	if !ok {
		return
	}
	posts := collectFunctionPosts(out, summary, refs, preCallTarget)
	for name, post := range posts {
		if !post.conflict {
			out.SetFact(flowstate.NewFactKey(name), certifiedPostAbstractValue(post.value, name))
		}
	}
	applyGlobalFormalBindings(out, summary, invocation, callSiteAuthenticated, command, preCallTarget)
	flowcertificate.ClearQualifiedLocalFacts(out, summary)
	applyResourceFunctionPosts(out, summary, invocation, callSiteAuthenticated, command)
}

func invocationAllowsCertifiedPost(command string, summary flowcall.Summary, invocation flowcall.SummaryInvocation) bool {
	if !invocation.Optional {
		return true
	}
	return command == "TRYCALL" && invocation.DefinitelyPresent && summary.Capability.ValidForRevision(summary.SourceRevision)
}

type abstractTargetSelector struct {
	value   flowvalue.Value
	known   bool
	changed bool
}

func currentAbstractTargetSelector(out flowstate.Reader) abstractTargetSelector {
	value, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	return abstractTargetSelector{value: value, known: found && value.IsConstant()}
}

func invalidateGlobalFunctionEffects(out flowstate.Editor, summary flowcall.Summary, preCallTarget abstractTargetSelector) {
	for name := range summary.Globals {
		invalidateFunctionReferenceAliases(out, name, "", true)
		clearAbstractVariableState(out, name)
	}
	for name := range summary.GlobalElements {
		base, suffix, ok := SplitArrayFactTarget(name)
		if !ok {
			base, suffix = name, ":0"
		}
		invalidateFunctionReferenceAliases(out, base, suffix, false)
		selector := preCallTarget
		if selector.changed && RuntimeCharacterImplicit(name, flowstate.ReaderIdentifierPolicy(out)) {
			selector.known = false
		}
		deleteAbstractFactAliasesAt(out, name, selector)
	}
}

func SplitArrayFactTarget(target string) (string, string, bool) {
	location := storage.ParseFact(target)
	if !location.Array || location.Base == "" || !location.Indexed {
		return "", "", false
	}
	return location.Base, ":" + location.Indexes, true
}

func factTargetAliases(out flowstate.Reader, target string) []string {
	selector, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	return factTargetAliasesAt(target, abstractTargetSelector{value: selector, known: found && selector.IsConstant()}, flowstate.ReaderIdentifierPolicy(out))
}

func factTargetAliasesAt(target string, selector abstractTargetSelector, policies ...pkpolicy.NamePolicy) []string {
	aliases := []string{target}
	base, suffix, ok := SplitArrayFactTarget(target)
	if !ok {
		return aliases
	}
	var policy pkpolicy.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	if rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy); character {
		parts, coordinates, valid := arrayFactCoordinates(suffix)
		if !valid {
			return aliases
		}
		if !selector.known {
			return aliases
		}
		if len(coordinates) == rank {
			aliases = append(aliases, flowvalue.AbstractArrayPrefix+base+":"+strconv.Itoa(selector.value.Min)+suffix)
		} else if len(coordinates) == rank+1 && coordinates[0] == selector.value.Min {
			aliases = append(aliases, flowvalue.AbstractArrayPrefix+base+":"+strings.Join(parts[1:], ":"))
		}
		return aliases
	}
	if suffix == ":0" {
		aliases = append(aliases, base)
	}
	return aliases
}

func arrayFactCoordinates(suffix string) ([]string, []int, bool) {
	parts := strings.Split(strings.TrimPrefix(suffix, ":"), ":")
	coordinates := make([]int, len(parts))
	for index, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || strconv.Itoa(value) != part {
			return nil, nil, false
		}
		coordinates[index] = value
	}
	return parts, coordinates, true
}

func deleteAbstractFactAliases(out flowstate.Editor, target string) {
	selector, found := out.LookupFact(flowstate.NewFactKey("TARGET"))
	deleteAbstractFactAliasesAt(out, target, abstractTargetSelector{value: selector, known: found && selector.IsConstant()})
}

func deleteAbstractFactAliasesAt(out flowstate.Editor, target string, selector abstractTargetSelector) {
	policy := flowstate.ReaderIdentifierPolicy(out)
	base, suffix, array := SplitArrayFactTarget(target)
	declaredBase := base
	if !array {
		declaredBase = target
	}
	if rank, declared := flowstate.DeclaredCharacterArrayRank(out, declaredBase); declared {
		_, coordinates, valid := arrayFactCoordinates(suffix)
		if !array || rank < 1 || !valid || len(coordinates) != rank+1 {
			clearAbstractVariableState(out, declaredBase)
		} else {
			out.DeleteFact(flowstate.NewFactKey(target))
		}
		return
	}
	if array {
		if rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy); character {
			parts, coordinates, valid := arrayFactCoordinates(suffix)
			if valid {
				switch {
				case len(coordinates) == rank && !selector.known:
					out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix + base + ":")
					return
				case len(coordinates) == rank+1 && (!selector.known || selector.value.Min == coordinates[0]):
					out.DeleteFact(flowstate.NewFactKey(flowvalue.AbstractArrayPrefix + base + ":" + strings.Join(parts[1:], ":")))
				}
			}
		}
	}
	for _, alias := range factTargetAliasesAt(target, selector, policy) {
		out.DeleteFact(flowstate.NewFactKey(alias))
	}
}

func setFunctionEffectAliasesAt(out flowstate.Editor, target string, value flowvalue.Value, preCallTarget abstractTargetSelector) {
	deleteAbstractFactAliasesAt(out, target, preCallTarget)
	postTarget := currentAbstractTargetSelector(out)
	if RuntimeCharacterImplicit(target, flowstate.ReaderIdentifierPolicy(out)) && abstractTargetSelectorChanged(preCallTarget, postTarget) {
		return
	}
	for _, alias := range factTargetAliases(out, target) {
		out.SetFact(flowstate.NewFactKey(alias), certifiedPostAbstractValue(value, alias))
	}
}

func abstractTargetSelectorChanged(before, after abstractTargetSelector) bool {
	return before.changed || before.known && (!after.known || before.value.Min != after.value.Min)
}

type referenceFunctionEffect struct {
	actual model.ActualOperand
	index  int
	rank   int
}

func invalidateReferenceFunctionEffects(out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, preCallTarget abstractTargetSelector) ([]referenceFunctionEffect, bool) {
	policy := flowstate.ReaderIdentifierPolicy(out)
	owner := flowcertificate.AbstractFunctionOwner(out)
	refs := make([]referenceFunctionEffect, 0, len(summary.RefParams))
	for index := range summary.RefParams {
		classified, ok := invocation.Actual(index)
		if !ok || classified.Kind == model.ActualUnknown {
			clearWritableValueFacts(out)
			return nil, false
		}
		classified = flowcertificate.NormalizeActualWithOwner(classified, policy, owner)
		if !invalidateReferenceFunctionEffect(out, summary, classified, index, preCallTarget) {
			clearWritableValueFacts(out)
			return nil, false
		}
		refs = append(refs, referenceFunctionEffect{actual: classified, index: index, rank: invocation.ActualArrayRank(index)})
	}
	return refs, true
}

func invalidateReferenceFunctionEffect(out flowstate.Editor, summary flowcall.Summary, classified model.ActualOperand, index int, preCallTarget abstractTargetSelector) bool {
	switch classified.Kind {
	case model.ActualName, model.ActualWholeArray, model.ActualElement:
		if classified.Kind == model.ActualElement && !classified.Exact {
			invalidateFunctionReferenceAliases(out, classified.Name, "", true)
			clearAbstractVariableState(out, classified.Name)
			return true
		}
		whole := summary.RefWhole[index] || len(summary.RefElements[index]) == 0
		if whole {
			invalidateFunctionReferenceAliases(out, classified.Name, "", true)
			clearAbstractVariableState(out, classified.Name)
		} else {
			for suffix := range summary.RefElements[index] {
				invalidateFunctionReferenceAliases(out, classified.Name, suffix, false)
				deleteAbstractFactAliasesAt(out, flowvalue.AbstractArrayPrefix+classified.Name+suffix, preCallTarget)
			}
		}
		return true
	}
	return false
}

func invalidateFunctionReferenceAliases(out flowstate.Editor, name, suffix string, whole bool) {
	rank, ref := out.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name))
	if !ref {
		if _, found := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); !found {
			return
		}
		if _, character := flowstate.DeclaredCharacterArrayRank(out, name); character {
			return
		}
		if _, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(name, flowstate.ReaderIdentifierPolicy(out)); character {
			return
		}
	}
	index := ""
	if !whole && (!ref || rank.IsConstant() && rank.Min == 1) {
		parts, _, valid := arrayFactCoordinates(suffix)
		if valid && len(parts) == 1 {
			index = parts[0]
		}
	}
	if ref {
		invalidateReferenceAliasesAt(out, name, index)
		return
	}
	invalidateReferenceFacts(out, index)
}

type functionPost struct {
	value    flowvalue.Value
	conflict bool
}

func collectFunctionPosts(out flowstate.Editor, summary flowcall.Summary, refs []referenceFunctionEffect, preCallTarget abstractTargetSelector) map[string]functionPost {
	type candidate struct {
		target string
		value  flowvalue.Value
	}
	var candidates []candidate
	add := func(target string, value flowvalue.Value) {
		if value.Tracked() {
			candidates = append(candidates, candidate{target: target, value: value})
		}
	}
	for name, value := range summary.GlobalValues {
		if summary.CertifiedPost.Global(name) {
			add(name, value)
		}
	}
	for _, ref := range refs {
		if ref.actual.Kind == model.ActualElement && !ref.actual.Exact {
			continue
		}
		whole := summary.RefWhole[ref.index] || len(summary.RefElements[ref.index]) == 0
		if value, ok := summary.RefValues[ref.index]; whole && ok && summary.CertifiedPost.Ref(ref.index) {
			add(ref.actual.Name, value)
			if ref.rank == 1 {
				add(flowvalue.AbstractArrayPrefix+ref.actual.Name+":0", value)
			}
		}
		for suffix, value := range summary.RefElementValues[ref.index] {
			if summary.CertifiedPost.RefElement(ref.index, suffix) {
				add(flowvalue.AbstractArrayPrefix+ref.actual.Name+suffix, value)
			}
		}
	}
	for _, candidate := range candidates {
		deleteAbstractFactAliasesAt(out, candidate.target, preCallTarget)
	}
	postTarget := currentAbstractTargetSelector(out)
	policy := flowstate.ReaderIdentifierPolicy(out)
	var posts map[string]functionPost
	var groups [][]string
	for _, candidate := range candidates {
		if RuntimeCharacterImplicit(candidate.target, policy) && abstractTargetSelectorChanged(preCallTarget, postTarget) {
			continue
		}
		if posts == nil {
			posts = make(map[string]functionPost)
		}
		aliases := factTargetAliasesAt(candidate.target, postTarget, policy)
		groups = append(groups, aliases)
		for _, alias := range aliases {
			previous, exists := posts[alias]
			if !exists {
				posts[alias] = functionPost{value: candidate.value}
				continue
			}
			if flowcertificate.KernelProofValue(previous.value) != flowcertificate.KernelProofValue(candidate.value) {
				previous.conflict = true
			} else {
				previous.value = flowcertificate.AbstractValueFromKernel(flowcertificate.KernelProofValue(candidate.value))
			}
			posts[alias] = previous
		}
	}
	for changed := true; changed; {
		changed = false
		for _, aliases := range groups {
			conflict := false
			for _, alias := range aliases {
				conflict = conflict || posts[alias].conflict
			}
			if !conflict {
				continue
			}
			for _, alias := range aliases {
				post := posts[alias]
				if !post.conflict {
					post.conflict = true
					posts[alias] = post
					changed = true
				}
			}
		}
	}
	return posts
}

func certifiedPostAbstractValue(value flowvalue.Value, target string) flowvalue.Value {
	value.Dependencies = ""
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, target)
}

func clearWritableValueFacts(out flowstate.Editor) {
	var facts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if !flowvalue.ImmutableAbstractName(fact.Name) &&
			(fact.Family == flowstate.FactScalar || fact.Family == flowstate.FactArray) {
			facts = append(facts, fact)
		}
		return true
	})
	for _, fact := range facts {
		out.DeleteFact(fact)
	}
}

func clearFunctionEffects(out flowstate.Editor, summary flowcall.Summary) {
	effects := summary.Effects | summary.UnknownEffects
	if summary.Certified&(flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects) !=
		flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects {
		effects |= contracts.EffectAll
	}
	if effects&contracts.EffectEngine != 0 {
		for _, name := range []string{"RESULT", "RESULTS", "ISTIMEOUT", "LINECOUNT", flowvalue.AbstractAlignmentFact} {
			clearAbstractVariableState(out, name)
		}
	}
	clearEffectStateView(out, effects)
}

func clearCharacterImplicitFacts(out flowstate.Editor) {
	if v, ok := out.(FactStateView); ok {
		v.State.InvalidateCharacterElements(v.Interner, func(name string) bool { return RuntimeCharacterImplicit(name, v.NamePolicy) })
		return
	}
	var facts []flowstate.FactKey
	out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		if RuntimeCharacterImplicit(fact.Name, flowstate.ReaderIdentifierPolicy(out)) {
			facts = append(facts, fact)
		}
		return true
	})
	for _, fact := range facts {
		out.DeleteFact(fact)
	}
}

func summaryInvalidatesTarget(summary flowcall.Summary) bool {
	if summary.TargetWrite {
		return true
	}
	if summary.UnknownWrites&flowcall.UnknownWriteEngine != 0 || summary.UnknownEffects&contracts.EffectEngine != 0 {
		return true
	}
	if (summary.Effects|summary.UnknownEffects)&contracts.EffectEngine == 0 {
		return false
	}
	if summary.Globals["TARGET"] {
		return true
	}
	return len(summary.Globals) == 0 && len(summary.GlobalElements) == 0 && len(summary.RefParams) == 0
}

func invocationWritesTarget(out flowstate.Reader, summary flowcall.Summary, invocation flowcall.SummaryInvocation) bool {
	policy := flowstate.ReaderIdentifierPolicy(out)
	owner := flowcertificate.AbstractFunctionOwner(out)
	for index := range summary.RefParams {
		actual, ok := invocation.Actual(index)
		if !ok || actual.Kind == model.ActualUnknown {
			continue
		}
		actual = flowcertificate.NormalizeActualWithOwner(actual, policy, owner)
		if flowir.StateName(policy, pkpolicy.NameVariables, actual.Name) == "TARGET" {
			return true
		}
	}
	return false
}

func applyResourceFunctionPosts(out flowstate.Editor, summary flowcall.Summary, invocation flowcall.SummaryInvocation, callSiteAuthenticated bool, command string) {
	if !invocationAllowsCertifiedPost(command, summary, invocation) || invocation.Tail ||
		invocation.Optional && !callSiteAuthenticated || summary.Certified&flowcall.SummaryCertifiedResourcePost == 0 {
		return
	}
	for name, value := range summary.ResourceValues {
		if summary.CertifiedPost.Resource(name) {
			out.SetFact(flowstate.NewFactKey(name), certifiedPostAbstractValue(value, name))
		}
	}
}

func clearUnknownWriteStateView(out flowstate.Editor, mask flowcall.UnknownWriteMask) {
	if mask&(flowcall.UnknownWriteGlobals|flowcall.UnknownWriteReferences) != 0 {
		var names []flowstate.FactKey
		out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
			if !strings.HasPrefix(fact.Name, "$") {
				names = append(names, fact)
			}
			return true
		})
		for _, fact := range names {
			out.DeleteFact(fact)
		}
	}
	if mask&flowcall.UnknownWriteArrayElements != 0 {
		out.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix)
		out.InvalidateFactFamily(flowstate.FactCharacter)
	}
	if mask&flowcall.UnknownWriteEngine != 0 {
		for _, name := range []string{"RESULT", "RESULTS", "TARGET", "MASTER", "ASSI", "PLAYER", "CHARANUM", "LINECOUNT"} {
			clearAbstractVariableState(out, name)
		}
		clearCharacterImplicitFacts(out)
	}
}

func clearEffectState(out flowvalue.Env, effects contracts.EffectMask) {
	clearEffectStateView(MapStateAccess(out), effects)
}

func clearEffectStateView(out flowstate.Editor, effects contracts.EffectMask) {
	if effects&contracts.EffectCharacter != 0 {
		var elements []flowstate.FactKey
		metadata, _ := out.LookupFact(flowstate.NewFactKey(flowvalue.AbstractCharacterArrayMetadataPrefix))
		out.RangeFacts(func(fact flowstate.FactKey, _ flowvalue.Value) bool {
			if array, ok := strings.CutPrefix(fact.Name, flowvalue.AbstractArrayPrefix); ok {
				name, _, indexed := strings.Cut(array, ":")
				_, declared := flowvalue.CharacterArrayMetadataRank(metadata, name)
				if !declared {
					_, declared = out.LookupFact(flowstate.NewFactKey(flowvalue.AbstractCharacterArrayMetadataPrefix + name))
				}
				if indexed && declared {
					elements = append(elements, fact)
				}
			}
			return true
		})
		for _, fact := range elements {
			out.DeleteFact(fact)
		}
		out.InvalidateFactFamily(flowstate.FactCharacter)
	}
	for effect, prefix := range map[contracts.EffectMask]string{
		contracts.EffectMap:       "$STATE:MAP:",
		contracts.EffectXML:       "$STATE:XML:",
		contracts.EffectDataTable: "$STATE:DT:",
		contracts.EffectGraphics:  "$STATE:GRAPHICS:",
		contracts.EffectSprite:    "$STATE:SPRITE:",
	} {
		if effects&effect != 0 {
			out.InvalidateFactPrefix(prefix)
		}
	}
	if effects&contracts.EffectGraphics != 0 {
		out.InvalidateFactPrefix("$STATE:SPRITE:")
		out.InvalidateFactPrefix("$STATE:SPRITEANIME:")
	}
	if effects&contracts.EffectSprite != 0 {
		out.InvalidateFactPrefix("$STATE:SPRITEANIME:")
	}
}

func ImmutableAbstractEnv(in flowvalue.Env) flowvalue.Env {
	out := flowvalue.Env{}
	for name, value := range in {
		if flowvalue.ImmutableAbstractName(name) {
			out[name] = value
		}
	}
	return out
}

func InvalidatesAbstractCallsReader(
	st flowir.SyntaxStatement,
	values flowstate.Reader,
	cached ...[]string,
) bool {
	if flowir.IsStaticCall(st.Command) || flowir.IsFormCall(st.Command) {
		return true
	}
	for _, name := range ExpressionEffectCalls(st, cached...) {
		if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(values), name); ok &&
			(spec.Name == "GETMETH" || spec.Name == "GETMETHS") {
			return true
		}
		if !flowcertificate.AbstractBuiltinShadowed(values, name) {
			if value, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + name)); value.IsConstant() {
				return true
			}
			if spec, ok := flowir.LookupBuiltinSpec(name); ok && spec.Kind&contracts.BuiltinMethod != 0 {
				if spec.SummaryPolicy().EvaluatesSource {
					if !evaluatedBuiltinCallsPreserve(st, name, flowstate.ReaderIdentifierPolicy(values), values) {
						return true
					}
					continue
				}
				if spec.Writes == 0 {
					continue
				}
			}
		}
		if value, _ := values.LookupFact(flowstate.NewFactKey("$PUREFUNC:" + name)); value.IsConstant() {
			continue
		}
		return true
	}
	return false
}

func evaluatedBuiltinCallsPreserve(st flowir.SyntaxStatement, name string, policy pkpolicy.NamePolicy, values flowstate.Reader) bool {
	if flowcertificate.AbstractBuiltinShadowed(values, name) {
		return false
	}
	found := false
	sources := evaluatedExprSources(st)
	if parts, ok := model.ParseAssignmentParts(st.Text, model.DefaultSyntaxPolicy()); ok && flowir.AssignmentStatement(st) {
		sources = []string{st.Text[parts.Equal+1:]}
	} else if strings.HasPrefix(st.Command, "PRINTFORM") && !strings.HasPrefix(st.Command, "PRINTFORMS") {
		sources = FormattedExpressionEffectSources(st.Operands)
	}
	for _, source := range sources {
		for _, call := range flowir.StatementExprCalls(flowir.SyntaxStatement{Command: "IF", Operands: source, Text: "IF " + source}) {
			if flowir.Key(call.Target) != name {
				continue
			}
			found = true
			if !formattedSourceEffectsPreserve(strings.Join(call.Args, ","), policy, values) {
				return false
			}
			witness := pklineage.RuntimeStatementPreservationWitness{
				Source: "IF " + call.Target + "(" + strings.Join(call.Args, ",") + ")",
				Fact:   "FORM_VALUE", NamePolicy: policy,
			}
			if !pklineage.VerifyRuntimeStatementPreservation(witness).Certified {
				return false
			}
		}
	}
	return found
}

func ExpressionEffectCalls(st flowir.SyntaxStatement, cached ...[]string) []string {
	if len(cached) > 0 {
		return cached[0]
	}
	var out []string
	for _, call := range flowir.StatementExprCalls(st) {
		out = append(out, flowir.Key(call.Target))
	}
	if flowir.RawTextCommand(st) {
		for _, source := range evaluatedExprSources(st) {
			out = append(out, expressionCallNames(source)...)
		}
	}
	if strings.Contains(st.Command, "FORM") || flowir.RawFormStringCommand(st.Command) ||
		strings.Contains(st.Text, `@"`) || strings.Contains(st.Text, `\@`) {
		for _, source := range FormattedExpressionEffectSources(st.Text) {
			out = append(out, expressionCallNames(source)...)
		}
	}
	return out
}
