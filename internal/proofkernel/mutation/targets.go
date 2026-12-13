package mutation

import (
	"slices"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

type MutationKind uint8

const (
	MutationGlobalWhole MutationKind = iota + 1
	MutationGlobalElement
	MutationRefWhole
	MutationRefElement
	MutationUnknownGlobals
	MutationUnknownRefs
	MutationUnknownElements
)

type MutationTarget struct {
	Kind      MutationKind
	Name      string
	Parameter int
	Suffix    string
}

func CanonicalMutationTargets(targets []MutationTarget) []MutationTarget {
	out := append([]MutationTarget(nil), targets...)
	return CanonicalMutationTargetsInPlace(out)
}

func CanonicalMutationTargetsWithPolicy(targets []MutationTarget, policy pkpolicy.NamePolicy) []MutationTarget {
	out := append([]MutationTarget(nil), targets...)
	return CanonicalMutationTargetsInPlaceWithPolicy(out, policy)
}

func CanonicalizeMutationTargets(targets []MutationTarget) []MutationTarget {
	return CanonicalMutationTargetsInPlace(targets)
}

func CanonicalizeMutationTargetsWithPolicy(targets []MutationTarget, policy pkpolicy.NamePolicy) []MutationTarget {
	return CanonicalMutationTargetsInPlaceWithPolicy(targets, policy)
}

func CanonicalMutationTargetsInPlace(targets []MutationTarget) []MutationTarget {
	return CanonicalMutationTargetsInPlaceWithPolicy(targets, pkpolicy.NamePolicy{})
}

func CanonicalMutationTargetsInPlaceWithPolicy(targets []MutationTarget, policy pkpolicy.NamePolicy) []MutationTarget {
	out := targets[:0]
	for _, target := range targets {
		target, ok := NormalizeMutationTargetWithPolicy(target, policy)
		if !ok {
			continue
		}
		out = append(out, target)
	}
	slices.SortFunc(out, CompareMutationTargets)
	return CompactMutationTargets(slices.Compact(out))
}

func NormalizeMutationTargetWithPolicy(target MutationTarget, policy pkpolicy.NamePolicy) (MutationTarget, bool) {
	switch target.Kind {
	case MutationGlobalWhole, MutationGlobalElement:
		var ok bool
		target.Name, ok = storage.ScopedName(policy, target.Name, "")
		if !ok || target.Name == "" {
			return MutationTarget{}, false
		}
	case MutationRefWhole, MutationRefElement:
		if target.Parameter < 0 {
			return MutationTarget{}, false
		}
	case MutationUnknownGlobals, MutationUnknownRefs, MutationUnknownElements:
		target.Name, target.Parameter, target.Suffix = "", 0, ""
	default:
		return MutationTarget{}, false
	}
	if target.Kind != MutationGlobalElement && target.Kind != MutationRefElement {
		target.Suffix = ""
	}
	return target, true
}

func CompactMutationTargets(targets []MutationTarget) []MutationTarget {
	coverage := mutationCoverage{
		unknownGlobals:  slices.Contains(targets, MutationTarget{Kind: MutationUnknownGlobals}),
		unknownRefs:     slices.Contains(targets, MutationTarget{Kind: MutationUnknownRefs}),
		unknownElements: slices.Contains(targets, MutationTarget{Kind: MutationUnknownElements}),
		globalWhole:     map[string]bool{}, refWhole: map[int]bool{},
	}
	for _, target := range targets {
		if target.Kind == MutationGlobalWhole {
			coverage.globalWhole[target.Name] = true
		}
		if target.Kind == MutationRefWhole {
			coverage.refWhole[target.Parameter] = true
		}
	}
	out := targets[:0]
	for _, target := range targets {
		if !coverage.covers(target) {
			out = append(out, target)
		}
	}
	return out
}

type mutationCoverage struct {
	unknownGlobals, unknownRefs, unknownElements bool
	globalWhole                                  map[string]bool
	refWhole                                     map[int]bool
}

func (c mutationCoverage) covers(target MutationTarget) bool {
	switch target.Kind {
	case MutationGlobalWhole:
		return c.unknownGlobals
	case MutationGlobalElement:
		return c.unknownGlobals || c.unknownElements || c.globalWhole[target.Name]
	case MutationRefWhole:
		return c.unknownRefs
	case MutationRefElement:
		return c.unknownRefs || c.unknownElements || c.refWhole[target.Parameter]
	default:
		return false
	}
}

func CompareMutationTargets(left, right MutationTarget) int {
	if left.Kind != right.Kind {
		return int(left.Kind) - int(right.Kind)
	}
	if left.Name != right.Name {
		return strings.Compare(left.Name, right.Name)
	}
	if left.Parameter != right.Parameter {
		return left.Parameter - right.Parameter
	}
	return strings.Compare(left.Suffix, right.Suffix)
}

func SameMutationTargets(left, right []MutationTarget) bool {
	return slices.Equal(CanonicalMutationTargets(left), CanonicalMutationTargets(right))
}

func SameCanonicalMutationTargets(left, right []MutationTarget) bool {
	return slices.Equal(left, right)
}

func SameClaimMutationTargets(actual, claim []MutationTarget, policies ...pkpolicy.NamePolicy) bool {
	policy := pkpolicy.NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	normalized := make([]MutationTarget, 0, len(claim))
	for _, target := range claim {
		var ok bool
		target, ok = NormalizeMutationTargetWithPolicy(target, policy)
		if !ok {
			return false
		}
		normalized = append(normalized, target)
	}
	slices.SortFunc(normalized, CompareMutationTargets)
	normalized = slices.Compact(normalized)
	return slices.Equal(actual, normalized)
}

func WidenMutationTargets(current, next []MutationTarget, policies ...pkpolicy.NamePolicy) []MutationTarget {
	policy := pkpolicy.NamePolicy{}
	if len(policies) != 0 {
		policy = policies[0]
	}
	next = CanonicalMutationTargetsWithPolicy(next, policy)
	if MutationTargetsSubset(current, next) {
		return next
	}
	return MergeMutationTargetsWithPolicy(policy, current, next)
}

func MutationTargetsSubset(subset, set []MutationTarget) bool {
	for left, right := 0, 0; left < len(subset); {
		for right < len(set) && CompareMutationTargets(set[right], subset[left]) < 0 {
			right++
		}
		if right >= len(set) || set[right] != subset[left] {
			return false
		}
		left++
	}
	return true
}

func MergeMutationTargetsWithPolicy(policy pkpolicy.NamePolicy, sets ...[]MutationTarget) []MutationTarget {
	size := 0
	for _, set := range sets {
		size += len(set)
	}
	out := make([]MutationTarget, 0, size)
	for _, set := range sets {
		out = append(out, set...)
	}
	return CanonicalMutationTargetsInPlaceWithPolicy(out, policy)
}
