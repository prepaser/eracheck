package lineage

import (
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

var callPreservationCacheKey = &struct{ marker byte }{}

type callPreservationKey struct {
	authority       *CFGAuthority
	availability    *source.FunctionAvailability
	proof           evidence.SummaryPreservationProof
	calleeProof     string
	calleeBound     bool
	revision        SummarySourceRevision
	formFingerprint [32]byte
	formFacts       string
	source          string
	statement       string
	function        string
	owner           string
	policy          string
	syntax          string
	command         string
	target          string
	fact            string
	statementID     uint64
	profile         EngineProfile
	profileBound    bool
}

type callPreservationCache struct {
	mu       sync.RWMutex
	verified map[callPreservationKey]struct{}
}

func runtimeCallPreservationCacheFor(w RuntimeFactCallPreserveWitness) (*callPreservationCache, callPreservationKey, bool) {
	site, authority := w.Site, w.Site.Authority
	snapshot, snapshotOK := w.Token.Snapshot()
	if authority == nil || !authority.Valid() || authority.Context() == nil || authority.Catalog() == nil ||
		!authority.Catalog().HasPrivateSnapshot() || site.Optional || site.Tail || len(site.Actuals) != 0 ||
		!snapshotOK || snapshot.ScopedUnknown || !w.Token.ValidForRevision(w.Revision) {
		return nil, callPreservationKey{}, false
	}
	if owner, ok := application.CallSiteFunctionOwner(site.FunctionIdentity, snapshot.Policy); ok && snapshot.Policy.Equal(NameFunctions, owner, site.Target) {
		return nil, callPreservationKey{}, false
	}
	key := callPreservationKey{
		authority: authority, availability: authority.FunctionAvailability(), proof: w.Token.PreservationProof(), revision: w.Revision,
		source: site.Source, statement: site.Statement, function: site.FunctionIdentity, owner: site.FunctionOwner,
		policy: site.NamePolicy.Revision(), syntax: site.SyntaxPolicy.Revision(), command: site.Command, target: site.Target,
		fact: w.Fact, statementID: site.StatementID, profile: site.Profile, profileBound: site.ProfileBound(),
	}
	target, ok := authority.Context().NamePolicy().Normalize(NameFunctions, site.Target)
	if !ok || target == "" {
		return nil, callPreservationKey{}, false
	}
	if callee, ok := authority.CertifiedSummaryProof(target); ok {
		key.calleeBound, key.calleeProof = true, callee.Seal()
	}
	if site.Form != nil {
		var ok bool
		key.formFingerprint = site.Form.Fingerprint()
		key.formFacts, ok = application.FormTargetFactsDigest(site.Form.Facts, site.NamePolicy)
		if !ok {
			return nil, callPreservationKey{}, false
		}
	}
	context := authority.Context()
	item, ok := context.LoadPrivateCache(callPreservationCacheKey)
	if !ok {
		item, ok = context.StorePrivateCache(callPreservationCacheKey, &callPreservationCache{verified: make(map[callPreservationKey]struct{})})
		if !ok {
			return nil, callPreservationKey{}, false
		}
	}
	return item.(*callPreservationCache), key, true
}
