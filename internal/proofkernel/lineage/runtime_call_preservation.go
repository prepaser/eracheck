package lineage

import (
	"slices"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func VerifyRuntimeFactCallPreservation(w RuntimeFactCallPreserveWitness) bool {
	if w.Buffer != nil || w.Conditional != nil {
		fact := canonicalRuntimeFactLineageWithPolicy(callSiteFactNameForOwner(w.Fact, w.Site.FunctionOwner, w.Site.NamePolicy), w.Site.NamePolicy)
		if fact == "" {
			return false
		}
		if w.Buffer != nil {
			if w.Conditional != nil || strings.HasPrefix(fact, runtimeFactStatePrefix) || !verifyGraphicsBuffer(w.Site, *w.Buffer, false) {
				return false
			}
		} else if !verifyConditionalFormattedPredicatePhase(w.Site, w.Conditional, false) {
			return false
		}
		left, _, _, assigned := syntax.StatementAssignmentParts(w.Site.Statement, w.Site.SyntaxPolicy)
		return !assigned || withSourceExpressionNamePolicy(left, w.Site.NamePolicy, w.Site.SyntaxPolicy, func(target summaryExprRef) bool {
			return target.node().kind == sourceIdentifier && !runtimeFactTargetsOverlap(fact, callSiteFactNameForOwner(target.symbol(), w.Site.FunctionOwner, w.Site.NamePolicy))
		})
	}
	if cache, key, ok := runtimeCallPreservationCacheFor(w); ok {
		cache.mu.RLock()
		_, found := cache.verified[key]
		cache.mu.RUnlock()
		if found {
			return true
		}
		if verifyRuntimeFactCallPreservation(w) {
			cache.mu.Lock()
			cache.verified[key] = struct{}{}
			cache.mu.Unlock()
			return true
		}
		return false
	}
	return verifyRuntimeFactCallPreservation(w)
}

func verifyRuntimeFactCallPreservation(w RuntimeFactCallPreserveWitness) bool {
	snapshot, snapshotOK := w.Token.Snapshot()
	fact := canonicalRuntimeFactLineageWithPolicy(callSiteFactNameForOwner(w.Fact, w.Site.FunctionOwner, w.Site.NamePolicy), w.Site.NamePolicy)
	checkedSite := w.Site
	if strings.Contains(w.Site.Statement, `\@`) {
		command, _ := sourceCommandWithPolicy(w.Site.Statement, w.Site.SyntaxPolicy)
		if !formattedOutput(command) {
			if _, _, ok := ConditionalFormattedCall(w.Site); ok {
				checkedSite.Statement = ""
			}
		}
	}
	if fact == "" || w.Site.Tail || !VerifyCallSite(checkedSite) ||
		!snapshotOK || w.Site.NamePolicy.Revision() != snapshot.Policy.Revision() || !snapshot.Policy.Equal(NameFunctions, snapshot.Function, w.Site.Target) {
		return false
	}
	if w.Site.Optional {
		if w.Site.Authority == nil {
			return false
		}
		present, known := w.Site.Authority.ResolveLiteralFor(w.Site.NamePolicy, w.Site.Target, w.Site.SyntaxPolicy)
		if !known || !present {
			return false
		}
	}
	if destination, ok := application.RawFormattedCallDestination(w.Site); ok {
		target, known := w.Site.NamePolicy.Normalize(NameVariables, destination)
		if !known || runtimeFactTargetsOverlap(fact, target) {
			return false
		}
	}
	if left, _, _, assignment := syntax.StatementAssignmentParts(w.Site.Statement, w.Site.SyntaxPolicy); assignment {
		if !withSourceExpressionNamePolicy(left, w.Site.NamePolicy, w.Site.SyntaxPolicy, func(target summaryExprRef) bool {
			if target.node().kind != sourceIdentifier {
				return false
			}
			name := callSiteFactNameForOwner(target.symbol(), w.Site.FunctionOwner, w.Site.NamePolicy)
			name = canonicalRuntimeFactLineageWithPolicy(name, w.Site.NamePolicy)
			return name != "" && !runtimeFactTargetsOverlap(fact, name)
		}) {
			return false
		}
	}
	if !w.Revision.Valid() || !w.Token.ValidForRevision(w.Revision) {
		return false
	}
	if !runtimePreservationTokenContextMatches(w.Token, w.Site.Target, w.Site.Profile, w.Site.ProfileBound(), w.Site.SyntaxPolicy, w.Site.Authority, w.Revision) {
		return false
	}
	owner, ownerOK := application.CallSiteFunctionOwner(w.Site.FunctionIdentity, snapshot.Policy)
	base := strings.TrimPrefix(fact, runtimeFactArrayPrefix)
	base, _, _ = strings.Cut(base, ":")
	if variable, qualifier, qualified := strings.Cut(base, "@"); qualified {
		if qualifier == "" || strings.Contains(qualifier, "@") {
			return false
		}
		owner, ownerOK, base = qualifier, true, variable
	}
	if ownerOK && !engine.IsScopedLocalFact(w.Fact, snapshot.Policy) && (snapshot.Policy.Equal(NameFunctions, owner, w.Site.Target) || snapshot.ScopedUnknown && StaticCallMayReenter(w.Site.Authority, w.Site.Target, owner, w.Site.NamePolicy, w.Site.SyntaxPolicy)) {
		view, known := sourceFunctionView(w.Site.Authority, owner)
		if !known {
			return false
		}
		names, known := StaticPrivateNames(w.Site.Authority, view.function.CFG.FunctionIdentity, w.Site.NamePolicy, w.Site.SyntaxPolicy)
		if !known || staticPrivateFact(names, base) {
			return false
		}
	}
	if engine.IsScopedLocalFact(w.Fact, snapshot.Policy) &&
		!w.Token.PreservesScopedLocalFact(w.Fact, w.Revision) {
		return false
	}
	if !runtimeCallSitePreservesEvaluatedActual(w.Site, fact) {
		return false
	}
	if snapshot.Effects == 0 && len(snapshot.Mutations) == 0 && snapshot.RefMask == 0 && !snapshot.ScopedUnknown {
		return true
	}
	bound := w.Site.Actuals
	var normalized []CallSiteActual
	for index, actual := range w.Site.Actuals {
		if name := callSiteActualNameForOwner(actual.Name, w.Site.FunctionOwner, w.Site.NamePolicy); name != actual.Name {
			if normalized == nil {
				normalized = append([]CallSiteActual(nil), bound...)
				bound = normalized
			}
			bound[index].Name = name
		}
	}
	actuals := summaryPreservationActuals(snapshot.RefMask, bound)
	effect := runtimeEffectOverlap(snapshot.Effects, fact, effectScope{w.Site.Authority, w.Site.FunctionIdentity, w.Site.NamePolicy})
	mutation := summaryPreservationMutationOverlap(snapshot.Mutations, bound, fact, snapshot.Policy)
	return actuals && !effect && !mutation
}

func runtimeCallSitePreservesEvaluatedActual(site CallSiteWitness, fact string) bool {
	command, operands := sourceCommandWithPolicy(trimSyntaxSpace(site.Source, site.SyntaxPolicy), site.SyntaxPolicy)
	if command == "" || !callSiteCommand(command) {
		return true
	}
	var actualSource string
	if callSiteForm(command) {
		name := sourceFormName(operands)
		if name == "" || !strings.HasPrefix(operands, name) {
			return false
		}
		actualSource = operands[len(name):]
	} else {
		target := sourceTargetWithPolicy(operands, site.NamePolicy)
		if target == "" {
			return false
		}
		trimmed := strings.TrimLeft(operands, " \t,:")
		if len(trimmed) < len(target) {
			return false
		}
		actualSource = trimmed[len(target):]
	}
	parts, ok := engine.CallSiteActualParts(actualSource, site.SyntaxPolicy)
	if !ok {
		return false
	}
	shadow, requireShadow := runtimeCallSiteShadowAuthority(site)
	context := runtimeSourceMutationContext{shadow: shadow, requireShadow: requireShadow, pruneConstants: true, scope: effectScope{site.Authority, site.FunctionIdentity, site.NamePolicy}}
	context.functionPresent = func(name string) (bool, bool) {
		if site.Authority != nil {
			return site.Authority.ResolveFor(site.NamePolicy, name, site.SyntaxPolicy)
		}
		return false, false
	}
	context.evaluateSource = func(expression summaryExprRef) bool {
		return runtimeSourceEvaluatedCallPreserves(expression, fact, site.NamePolicy, site.SyntaxPolicy, shadow, requireShadow,
			site.Authority, site.Profile, site.ProfileBound())
	}
	for _, part := range parts {
		var scan runtimeSourceMutationScan
		if !withSourceExpressionNamePolicy(part, callSiteExpressionPolicy(site.NamePolicy), site.SyntaxPolicy, func(expression summaryExprRef) bool {
			scan = scanRuntimeSourceMutations(expression, fact, site.NamePolicy, context)
			return true
		}) {
			return false
		}
		if scan.overlaps || scan.unknown {
			return false
		}
	}
	return true
}

func runtimeSourceEvaluatesArguments(name string) bool {
	switch name {
	case "STRFORM", "GETMETH", "GETMETHS":
		return true
	default:
		return false
	}
}

func runtimeSourceEvaluatedCallPreserves(
	expression summaryExprRef,
	fact string,
	policy NamePolicy,
	syntax SyntaxPolicy,
	shadow *proofsource.FunctionShadowAuthority,
	requireShadow bool,
	authority *CFGAuthority,
	profile EngineProfile,
	profileBound bool,
) bool {
	if !expression.valid() || expression.node().kind != sourceCall {
		return false
	}
	rawName := expression.symbol()
	name := key(rawName)
	if !runtimeSourceEvaluatesArguments(name) || !policy.Equal(NameFunctions, rawName, name) ||
		runtimeSourceFunctionShadowed(runtimeSourceMutationContext{shadow: shadow, requireShadow: requireShadow}, rawName, policy) {
		return false
	}
	contract, ok := verifierMethodContractAnyRuntime(name, int(expression.node().count))
	if !ok || contract.Disposition != "modeled" {
		return false
	}
	witness := RuntimeStatementPreservationWitness{
		Fact: fact, NamePolicy: policy, SyntaxPolicy: syntax,
		Profile: profile, profileBound: profileBound, Authority: authority,
		FunctionShadowAuthority: shadow, RequireFunctionShadowAuthority: requireShadow,
	}
	switch name {
	case "STRFORM":
		verifier := evaluatedSourceVerifier{witness: witness, fact: fact, strings: map[string]bool{}}
		return verifier.visit(expression, false) && len(verifier.pending) == 0
	case "GETMETH", "GETMETHS":
		return runtimeDynamicMethodPreserves(expression, witness)
	default:
		return false
	}
}

func runtimeDynamicMethodPreserves(expression summaryExprRef, witness RuntimeStatementPreservationWitness) bool {
	node := expression.node()
	if node.count < 1 || expression.arg(0).node().kind != sourceString {
		return false
	}
	rawTarget := expression.arg(0).symbol()
	if strings.TrimSpace(rawTarget) == "" || witness.Authority == nil || !witness.Authority.Valid() ||
		witness.NamePolicy.Revision() != witness.Authority.PolicyRevision() || !witness.Authority.SyntaxMatches(witness.SyntaxPolicy) ||
		witness.profileBound && witness.Authority.Profile() != witness.Profile {
		return false
	}
	target, ok := witness.NamePolicy.NormalizeLiteral(NameFunctions, rawTarget)
	if !ok || target == "" {
		return false
	}
	present, known := witness.Authority.ResolveLiteralFor(witness.NamePolicy, rawTarget, witness.SyntaxPolicy)
	if !known {
		return false
	}
	if !present {
		return runtimeDynamicFallbackPreserves(expression, witness)
	}
	return runtimeDynamicUserMethodPreserves(expression, witness, target)
}

func runtimeDynamicFallbackPreserves(expression summaryExprRef, witness RuntimeStatementPreservationWitness) bool {
	if expression.node().count < 2 {
		return true
	}
	if runtimeDynamicNamedMutationPreserves(expression.arg(1), witness) {
		return true
	}
	context := runtimeDynamicMethodMutationContext(witness)
	scan := scanRuntimeSourceMutations(expression.arg(1), witness.Fact, witness.NamePolicy, context)
	return !scan.overlaps && !scan.unknown
}

func runtimeDynamicNamedMutationPreserves(expression summaryExprRef, witness RuntimeStatementPreservationWitness) bool {
	if !expression.valid() || expression.node().kind != sourceCall {
		return false
	}
	rawName := expression.symbol()
	name := key(rawName)
	if name != "SETVAR" && name != "VARSETEX" || !witness.NamePolicy.Equal(NameFunctions, rawName, name) ||
		runtimeSourceFunctionShadowed(runtimeSourceMutationContext{shadow: witness.FunctionShadowAuthority, requireShadow: witness.RequireFunctionShadowAuthority}, rawName, witness.NamePolicy) ||
		expression.node().count < 2 || expression.arg(0).node().kind != sourceString {
		return false
	}
	target := canonicalRuntimeFactTargetWithPolicy(expression.arg(0).symbol(), witness.NamePolicy)
	if target == "" || runtimeFactTargetsOverlap(witness.Fact, target) {
		return false
	}
	context := runtimeDynamicMethodMutationContext(witness)
	for index := 1; index < int(expression.node().count); index++ {
		scan := scanRuntimeSourceMutations(expression.arg(index), witness.Fact, witness.NamePolicy, context)
		if scan.overlaps || scan.unknown {
			return false
		}
	}
	return true
}

func runtimeDynamicUserMethodPreserves(expression summaryExprRef, witness RuntimeStatementPreservationWitness, target string) bool {
	authority := witness.Authority
	function, revision, ok := engine.CurrentCallee(authority, target)
	if !ok || !revision.Valid() || function.Name == "" {
		return false
	}
	wantString := key(expression.symbol()) == "GETMETHS"
	if function.StringReturn != wantString {
		return false
	}
	bundle, ok := engine.LookupSummary(authority, target)
	if !ok || !bundle.ValidRevision() || bundle.Capability == nil || !bundle.Capability.ValidForRevision(revision) ||
		bundle.Capability.Profile() != witness.Profile || bundle.Capability.SyntaxPolicy().Revision() != witness.SyntaxPolicy.Revision() ||
		bundle.Capability.NamePolicyRevision() != witness.NamePolicy.Revision() {
		return false
	}
	capability := bundle.Capability
	state, stateOK := capability.StateSnapshot()
	if !stateOK || state.Fields&SummaryCallSafetyFields != SummaryCallSafetyFields || !state.MayReturn ||
		(slices.Contains(state.RefParameters, true)) || state.Writes != 0 ||
		runtimeEffectOverlap(state.Effects|state.Unknown, witness.Fact, effectScope{witness.Authority, witness.functionIdentity, witness.NamePolicy}) ||
		summaryPreservationMutationOverlap(state.Mutations, nil, witness.Fact, witness.NamePolicy) {
		return false
	}
	actualCount := int(expression.node().count) - 2
	if actualCount < 0 {
		actualCount = 0
	}
	if !engine.SummaryCallArity(capability, uint16(actualCount), witness.SyntaxPolicy) {
		return false
	}
	context := runtimeDynamicMethodMutationContext(witness)
	for index := 0; index < actualCount; index++ {
		scan := scanRuntimeSourceMutations(expression.arg(index+2), witness.Fact, witness.NamePolicy, context)
		if scan.overlaps || scan.unknown {
			return false
		}
	}
	return true
}

func runtimeDynamicMethodMutationContext(witness RuntimeStatementPreservationWitness) runtimeSourceMutationContext {
	context := runtimeSourceMutationContext{
		shadow: witness.FunctionShadowAuthority, requireShadow: witness.RequireFunctionShadowAuthority, pruneConstants: true, scope: statementEffectScope(witness),
	}
	context.functionPresent = func(name string) (bool, bool) {
		if witness.Authority == nil {
			return false, false
		}
		return witness.Authority.ResolveFor(witness.NamePolicy, name, witness.SyntaxPolicy)
	}
	context.evaluateSource = func(expression summaryExprRef) bool {
		return runtimeSourceEvaluatedCallPreserves(expression, witness.Fact, witness.NamePolicy, witness.SyntaxPolicy,
			witness.FunctionShadowAuthority, witness.RequireFunctionShadowAuthority, witness.Authority, witness.Profile, witness.profileBound)
	}
	return context
}

func runtimeCallSiteShadowAuthority(site CallSiteWitness) (*proofsource.FunctionShadowAuthority, bool) {
	if site.Authority == nil {
		return nil, false
	}
	authority, ok := site.Authority.IssueFunctionShadowAuthority()
	if !ok {
		return nil, true
	}
	return &authority, true
}

func summaryPreservationActuals(mask uint64, actuals []CallSiteActual) bool {
	for index := 0; mask != 0; index, mask = index+1, mask>>1 {
		if mask&1 != 0 && (index >= len(actuals) || !callPreservationActual(actuals[index])) {
			return false
		}
	}
	return true
}

func callPreservationActual(actual CallSiteActual) bool {
	switch actual.Kind {
	case CallSiteActualName, CallSiteActualWholeArray:
		return actual.Name != ""
	case CallSiteActualElement:
		return actual.Name != "" && actual.Exact
	default:
		return false
	}
}

func summaryPreservationMutationOverlap(mutations []MutationTarget, actuals []CallSiteActual, fact string, policy NamePolicy) bool {
	for _, mutation := range mutations {
		switch mutation.Kind {
		case MutationUnknownGlobals, MutationUnknownRefs, MutationUnknownElements:
			return true
		case MutationGlobalWhole:
			if summaryGlobalWholeOverlaps(mutation.Name, fact, policy) {
				return true
			}
		case MutationGlobalElement:
			target := canonicalRuntimeFactLineageWithPolicy(runtimeFactArrayPrefix+mutation.Name+mutation.Suffix, policy)
			if target == "" || runtimeFactMutationTargetsOverlap(fact, target, nil, policy) {
				return true
			}
		case MutationRefWhole:
			if summaryRefWholeOverlaps(actuals, mutation.Parameter, fact, policy) {
				return true
			}
		case MutationRefElement:
			if summaryRefElementOverlaps(actuals, mutation.Parameter, mutation.Suffix, fact, policy) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func summaryGlobalWholeOverlaps(name, fact string, policies ...NamePolicy) bool {
	policy := NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	name, ok := policy.Normalize(NameVariables, name)
	if !ok || name == "" {
		return true
	}
	fact = canonicalRuntimeFactLineageWithPolicy(fact, policy)
	return fact == name || strings.HasPrefix(fact, runtimeFactArrayPrefix+name+":")
}

func summaryRefWholeOverlaps(actuals []CallSiteActual, parameter int, fact string, policy NamePolicy) bool {
	if parameter < 0 || parameter >= len(actuals) {
		return true
	}
	actual := actuals[parameter]
	switch actual.Kind {
	case CallSiteActualName, CallSiteActualWholeArray:
		name := canonicalRuntimeFactLineageWithPolicy(actual.Name, policy)
		return name == "" || fact == name || strings.HasPrefix(fact, runtimeFactArrayPrefix+name+":")
	case CallSiteActualElement:
		if !actual.Exact {
			return true
		}
		name := canonicalRuntimeFactLineageWithPolicy(actual.Name, policy)
		return name == "" || fact == name || strings.HasPrefix(fact, runtimeFactArrayPrefix+name+":")
	default:
		return true
	}
}

func summaryRefElementOverlaps(actuals []CallSiteActual, parameter int, suffix, fact string, policy NamePolicy) bool {
	if parameter < 0 || parameter >= len(actuals) || !callPreservationActual(actuals[parameter]) {
		return true
	}
	target := callRefElementFact(actuals, parameter, suffix, policy)
	return target == "" || runtimeFactTargetsOverlap(fact, target)
}
