package lineage

import (
	"reflect"
	"slices"
	"sync"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type runtimeAuthoritySnapshot struct {
	authority    CFGAuthority
	availability proofsource.FunctionAvailability
}

func snapshotRuntimeAuthority(a *CFGAuthority) runtimeAuthoritySnapshot {
	return runtimeAuthoritySnapshot{authority: *a, availability: *a.FunctionAvailability()}
}

func (s *runtimeAuthoritySnapshot) matches(a *CFGAuthority) bool {
	return a.Valid() && reflect.DeepEqual(*a, s.authority) && reflect.DeepEqual(*a.FunctionAvailability(), s.availability)
}

// RuntimeFactLineageSession retains source-verified predecessor states for one
// immutable witness. Changed source, authority, value or transitions start a
// new verification.
type RuntimeFactLineageSession struct {
	mu          sync.Mutex
	authority   *CFGAuthority
	snapshot    runtimeAuthoritySnapshot
	fact        string
	value       Value
	function    string
	policy      NamePolicy
	syntax      SyntaxPolicy
	profile     EngineProfile
	sources     []string
	transitions []RuntimeFactTransition
	shadows     []*proofsource.FunctionShadowAuthority
	verifier    *runtimeFactLineageVerifier
}

func (s *RuntimeFactLineageSession) Verify(w RuntimeFactLineageWitness) bool {
	if s == nil {
		return VerifyRuntimeFactLineage(w)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.matches(w) {
		if ok, _ := s.verifier.entry(w.Node, w.Value); ok && s.validAuthorities(w.CFG) {
			return true
		}
	}
	s.verifier = nil
	return verifyRuntimeFactLineage(w, false, s).Verified
}

// VerifyBoundEntry queries only the session's private snapshot. Call Verify
// to supply new evidence or to retry a failed entry with refined edges.
func (s *RuntimeFactLineageSession) VerifyBoundEntry(node int, value Value, authority *CFGAuthority) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verifier == nil || value != s.value || authority != s.authority {
		return false
	}
	cfg := s.verifier.certificate()
	if !s.validAuthorities(cfg) {
		return false
	}
	ok, _ := s.verifier.entry(node, value)
	return ok && s.validAuthorities(cfg)
}

func (s *RuntimeFactLineageSession) matches(w RuntimeFactLineageWitness) bool {
	if s.verifier == nil || w.CFG.Authority == nil || w.CFG.Authority != s.authority ||
		!w.CFG.Authority.Valid() || w.Node < 0 || w.Node >= len(s.sources) ||
		w.Fact != s.fact || w.Value != s.value || w.CFG.FunctionIdentity != s.function ||
		w.CFG.NamePolicy != s.policy || w.CFG.SyntaxPolicy != s.syntax || w.CFG.Profile != s.profile ||
		len(w.CFG.Nodes) != len(s.sources) || hasRuntimeFactFormBinding(w.CFG) {
		return false
	}
	for i, node := range w.CFG.Nodes {
		if node.Source != s.sources[i] {
			return false
		}
	}
	if !runtimeCFGSourceMatches(w.CFG) || !reflect.DeepEqual(w.Transitions, s.transitions) {
		return false
	}
	return s.validAuthorities(w.CFG)
}

func (s *RuntimeFactLineageSession) validAuthorities(cfg CFGCertificate) bool {
	if !s.snapshot.matches(cfg.Authority) {
		return false
	}
	for _, shadow := range s.shadows {
		if !proofFunctionShadowCompatible(cfg, shadow) {
			return false
		}
	}
	return true
}

func (s *RuntimeFactLineageSession) remember(w RuntimeFactLineageWitness, verifier runtimeFactLineageVerifier) {
	authority := w.CFG.Authority
	if authority == nil || !authority.Valid() || hasRuntimeFactFormBinding(w.CFG) {
		return
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() {
		return
	}
	transitions := make([]RuntimeFactTransition, len(w.Transitions))
	var shadows []*proofsource.FunctionShadowAuthority
	for i, original := range w.Transitions {
		if original.Call != nil || original.PreserveCall != nil || original.PreserveMutation != nil || original.CharacterDataPreservation != nil ||
			original.Witness.SourceValue != nil || original.Witness.SourceConstant != nil || original.Witness.SystemSlot != nil ||
			original.Witness.Selector != nil || original.Witness.CharacterDataElement != nil || original.Witness.NestedIncrement != nil ||
			len(original.Witness.IDs) != 0 || len(original.Witness.Catalog.Sources) != 0 || len(original.Witness.Catalog.CFLAGAliases) != 0 ||
			original.Witness.Kind != 0 && original.Witness.Kind != RuntimeFactDirectAssignment ||
			original.Witness.Authority != nil && original.Witness.Authority != authority {
			return
		}
		transition := original
		transition.Witness.Declarations = slices.Clone(original.Witness.Declarations)
		transition.Witness.IDs = slices.Clone(original.Witness.IDs)
		transition.Witness.Catalog.Sources = slices.Clone(original.Witness.Catalog.Sources)
		transition.Witness.Catalog.CFLAGAliases = slices.Clone(original.Witness.Catalog.CFLAGAliases)
		if statement := original.PreserveStatement; statement != nil {
			if statement.Selector != nil || len(statement.Calls) != 0 || len(statement.StringFacts) != 0 ||
				len(statement.BreakSelectors) != 0 || statement.outputCFG != nil || statement.TerminalOutputDivisor != nil ||
				statement.AbsentOptionalFormProof != nil || statement.AbsentOptionalSlots != nil ||
				statement.Authority != nil && statement.Authority != authority {
				return
			}
			copy := *statement
			copy.Declarations = slices.Clone(statement.Declarations)
			copy.Calls = slices.Clone(statement.Calls)
			copy.StringFacts = slices.Clone(statement.StringFacts)
			copy.BreakSelectors = slices.Clone(statement.BreakSelectors)
			transition.PreserveStatement = &copy
			if statement.FunctionShadowAuthority != nil && !slices.Contains(shadows, statement.FunctionShadowAuthority) {
				shadows = append(shadows, statement.FunctionShadowAuthority)
			}
		}
		transitions[i] = transition
	}
	s.authority, s.fact, s.value = authority, w.Fact, w.Value
	s.snapshot = snapshotRuntimeAuthority(authority)
	s.function, s.policy, s.syntax, s.profile = w.CFG.FunctionIdentity, w.CFG.NamePolicy, w.CFG.SyntaxPolicy, w.CFG.Profile
	s.sources = make([]string, len(w.CFG.Nodes))
	for i, node := range w.CFG.Nodes {
		s.sources[i] = node.Source
	}
	s.transitions = transitions
	s.shadows = shadows
	verifier.transitions = make(map[int]RuntimeFactTransition, len(transitions))
	for _, transition := range transitions {
		verifier.transitions[transition.Node] = transition
	}
	s.verifier = &verifier
}
