package lineage

import summary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

// runtimeSummaryTokenContext authenticates a token against the runtime
// profile and syntax policy, then rebinds it to the current source authority
// when one is available. The revision supplied by a caller alone is not a
// source lookup and therefore cannot authenticate a stale callee.
func runtimeSummaryTokenContext(function string, profile EngineProfile, syntax SyntaxPolicy, authority *CFGAuthority, revision SummarySourceRevision, tokenRevision func() SummarySourceRevision, tokenProfile EngineProfile, tokenSyntax string, tokenCatalog bool, tokenContext [32]byte) bool {
	if function == "" || tokenProfile != profile || tokenSyntax != syntax.Revision() || !revision.Valid() || !revision.Matches(tokenRevision()) {
		return false
	}
	if authority == nil {
		return true
	}
	current, currentRevision, contextHash, ok := runtimeCurrentCallee(authority, function)
	if !ok || !currentRevision.Valid() || !currentRevision.Matches(tokenRevision()) {
		return false
	}
	if tokenCatalog != summary.SummaryFunctionCatalogPresent(current) {
		return false
	}
	return !tokenCatalog || tokenContext == contextHash
}

func runtimeCurrentCallee(authority *CFGAuthority, name string) (summary.SummaryFunction, SummarySourceRevision, [32]byte, bool) {
	if authority == nil || !authority.Valid() || authority.Context() == nil {
		return summary.SummaryFunction{}, SummarySourceRevision{}, [32]byte{}, false
	}
	normalized, ok := authority.Context().NamePolicy().Normalize(NameFunctions, name)
	if !ok || normalized == "" {
		return summary.SummaryFunction{}, SummarySourceRevision{}, [32]byte{}, false
	}
	if available, known := authority.Resolve(NameFunctions, normalized); !known || !available {
		return summary.SummaryFunction{}, SummarySourceRevision{}, [32]byte{}, false
	}
	if view, ok := cachedSourceFunction(authority, normalized); ok &&
		view.function.Profile == authority.Profile() && authority.SyntaxMatches(view.function.SyntaxPolicy) &&
		view.function.NamePolicy.Revision() == authority.PolicyRevision() {
		function := view.function
		proof, found := authority.CertifiedSummaryProof(normalized)
		if found {
			function.Debug = proof.Debug()
		}
		hash, revision := view.summaryContext(function.Debug)
		if found {
			revision = SummarySourceRevision{Identity: proof.Identity(), SHA256: proof.SourceSHA256()}
		}
		return function, revision, hash, revision.Valid()
	}
	current, revision, ok := summary.CurrentCallee(authority, normalized)
	if !ok {
		return summary.SummaryFunction{}, SummarySourceRevision{}, [32]byte{}, false
	}
	return current, revision, summary.SummaryFunctionContextHash(current), true
}

func runtimePostTokenContextMatches(token SummaryPostToken, function string, profile EngineProfile, profileBound bool, syntax SyntaxPolicy, authority *CFGAuthority) bool {
	snapshot, ok := token.Snapshot()
	if !ok {
		return false
	}
	if !profileBound && authority == nil && profile == EngineCommon {
		profile = snapshot.Profile
	}
	return runtimeSummaryTokenContext(function, profile, syntax, authority, token.SourceRevision(), token.SourceRevision, snapshot.Profile, snapshot.SyntaxRevision, snapshot.ContextCatalog, snapshot.ContextHash)
}

func runtimePreservationTokenContextMatches(token SummaryPreservationToken, function string, profile EngineProfile, profileBound bool, syntax SyntaxPolicy, authority *CFGAuthority, revision SummarySourceRevision) bool {
	snapshot, ok := token.Snapshot()
	if !ok {
		return false
	}
	if !profileBound && authority == nil && profile == EngineCommon {
		profile = snapshot.Profile
	}
	return runtimeSummaryTokenContext(function, profile, syntax, authority, revision, token.SourceRevision, snapshot.Profile, snapshot.SyntaxRevision, snapshot.ContextCatalog, snapshot.ContextHash)
}

func runtimeExpressionCallContextMatches(call RuntimeExpressionCallPreservationWitness, profile EngineProfile, profileBound bool, syntax SyntaxPolicy, authority *CFGAuthority) bool {
	if call.Target == "" {
		return false
	}
	snapshot, ok := call.Token.Snapshot()
	if !ok {
		return false
	}
	if authority == nil {
		return snapshot.SyntaxRevision == syntax.Revision() && (!profileBound && profile == EngineCommon || snapshot.Profile == profile)
	}
	return runtimePreservationTokenContextMatches(call.Token, call.Target, profile, profileBound, syntax, authority, call.Revision)
}
