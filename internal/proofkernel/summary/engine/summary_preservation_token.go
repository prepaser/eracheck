package engine

import (
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type SummaryPreservationToken struct {
	function       string
	policy         policy2.NamePolicy
	profile        value.EngineProfile
	syntax         string
	identity       string
	sourceHash     [32]byte
	contextHash    [32]byte
	contextCatalog bool
	seal           [32]byte
	footprint      *summaryPreservationFootprint
	proof          evidence.SummaryPreservationProof
}

type summaryPreservationFootprint struct {
	effects            uint64
	mutations          []mutation2.MutationTarget
	refMask            uint64
	scopedLocalWrites  []string
	scopedLocalUnknown bool
}

func summaryPreservationToken(function SummaryFunction, state summaryState, fields SummaryField, sourceBound, callsBound bool, sourcePure bool, sourceFunction SummaryFunction, program summaryProgram, revision source.Revision) SummaryPreservationToken {
	if !function.NamePolicy.ForSourceNamesKnown() {
		return SummaryPreservationToken{}
	}
	pureForm := !callsBound && sourceBound && function.StringReturn && sourcePure && summarySourceLiteralFormCalls(sourceFunction)
	if !sourceBound || !callsBound && !pureForm || !state.mayReturn && !pureForm || state.writes != 0 && !pureForm || !validSummaryRefDeclarations(function) || fields&SummaryCallSafetyFields != SummaryCallSafetyFields && !pureForm {
		return SummaryPreservationToken{}
	}
	refMask, ok := summaryPreservationRefMask(state.refParameters)
	if !ok {
		return SummaryPreservationToken{}
	}
	token := SummaryPreservationToken{function: summaryFunctionDefinitionKey(function), policy: function.NamePolicy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: summarySourceRevisionHash(revision), contextHash: summaryFunctionContextHash(function), contextCatalog: summaryFunctionCatalog(function) != nil}
	effects := state.effects | state.unknown
	mutations := mutation2.CanonicalMutationTargetsWithPolicy(state.mutations, function.NamePolicy)
	if pureForm {
		effects, mutations = 0, nil
	}
	if effects != 0 || len(mutations) != 0 || refMask != 0 {
		token.footprint = &summaryPreservationFootprint{effects: effects, mutations: append([]mutation2.MutationTarget(nil), mutations...), refMask: refMask}
	}
	scoped := summaryScopedLocalWriteFootprint(program)
	if token.footprint == nil && (len(scoped.writes) != 0 || scoped.unknown) {
		token.footprint = &summaryPreservationFootprint{}
	}
	if token.footprint != nil {
		token.footprint.scopedLocalWrites = scoped.writes
		token.footprint.scopedLocalUnknown = scoped.unknown
	}
	token.proof, _ = evidence.IssueSummaryPreservationProof(evidence.SummaryPreservationProofInput{Function: token.function, SourceSHA256: hex.EncodeToString(token.sourceHash[:]), PolicyRevision: token.policy.Revision(), SyntaxRevision: token.syntax, Profile: uint8(token.profile), ContextSHA256: hex.EncodeToString(token.contextHash[:]), Effects: effects, MutationSHA256: summaryPreservationMutationDigest(token.footprint), RefMask: refMask, ScopedWritesSHA256: summaryPreservationScopedWritesDigest(token.footprint)})
	token.seal = summaryPreservationSeal(token)
	return token
}

func summaryPreservationMutationDigest(footprint *summaryPreservationFootprint) string {
	if footprint == nil || len(footprint.mutations) == 0 {
		return ""
	}
	h := evidence.NewDigest()
	for _, mutation := range footprint.mutations {
		h.WriteString(string([]byte{byte(mutation.Kind)}))
		h.WriteString(mutation.Name)
		h.WriteUint64(uint64(int64(mutation.Parameter)))
		h.WriteString(mutation.Suffix)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func summaryPreservationScopedWritesDigest(footprint *summaryPreservationFootprint) string {
	if footprint == nil || len(footprint.scopedLocalWrites) == 0 {
		return ""
	}
	h := evidence.NewDigest()
	for _, write := range footprint.scopedLocalWrites {
		h.WriteString(write)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (t SummaryPreservationToken) PreservationProof() evidence.SummaryPreservationProof {
	return t.proof
}

func (t SummaryPreservationToken) PreservesScopedLocalFact(fact string, revision source.Revision) bool {
	if !t.valid() || !t.ValidForRevision(revision) {
		return false
	}
	name, ok := summaryScopedLocalFactKey(fact, t.policy)
	if !ok {
		return false
	}
	if t.footprint == nil {
		return true
	}
	if t.footprint.scopedLocalUnknown {
		return false
	}
	for _, write := range t.footprint.scopedLocalWrites {
		if write == name {
			return false
		}
	}
	return true
}

func summaryPreservationRefMask(refs []bool) (uint64, bool) {
	var mask uint64
	for index, ref := range refs {
		if ref {
			if index >= 64 {
				return 0, false
			}
			mask |= uint64(1) << index
		}
	}
	return mask, true
}
