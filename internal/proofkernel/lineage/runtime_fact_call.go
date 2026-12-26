package lineage

import (
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

const (
	runtimeFactStatePrefix = "$STATE:"
	runtimeFactArrayPrefix = storage.ArrayPrefix
)

// RuntimeFactCallPostKind identifies the certified callee post-state bound to
// an exact call site.
type RuntimeFactCallPostKind uint8

const (
	RuntimeFactCallPostGlobal RuntimeFactCallPostKind = iota + 1
	RuntimeFactCallPostRef
	RuntimeFactCallPostRefElement
	RuntimeFactCallPostCharacterCount
	RuntimeFactCallPostResource
	RuntimeFactCallPostGlobalFormal
	RuntimeFactCallPostStaticPrivate
	RuntimeFactCallPostGlobalIncrement
	RuntimeFactCallPostGlobalIncrementResult
	RuntimeFactCallPostGlobalMutatingIncrement
)

// RuntimeFactCallWitness binds an exact normal call to an opaque post token.
// The token is issued only by summary verification in this package.
type RuntimeFactCallWitness struct {
	Site             CallSiteWitness
	Fact             string
	Value            Value
	Previous         Value
	Post             SummaryPostToken
	Revision         SummarySourceRevision
	PostKind         RuntimeFactCallPostKind
	Parameter        int
	Suffix           string
	OptionalPresence *OptionalCallPresenceWitness
	Capability       *SummaryCapability
	Conditional      *RuntimeFactLineageWitness
	Input            *RuntimeFactLineageWitness
	ActualShape      proofsource.VariableShapeCapability
	ChoicePosts      []FormChoicePost
}

type FormChoicePost struct {
	Target   string
	Post     SummaryPostToken
	Revision SummarySourceRevision
}

// OptionalCallPresenceWitness proves that an optional static call has a
// unique, source-bound definition. It never makes a missing or ambiguous
// target behave like a normal call; it only permits character/resource posts
// after the call site and the callee capability agree on the same revision.
type OptionalCallPresenceWitness struct {
	Target     string
	Capability *SummaryCapability
	Revision   SummarySourceRevision
}

func verifyOptionalCallPresence(site CallSiteWitness, post SummaryPostToken, presence *OptionalCallPresenceWitness) bool {
	return site.Optional && key(site.Command) == "TRYCALL" && presence != nil && key(site.Target) == key(presence.Target) &&
		presence.Capability != nil && presence.Capability.MatchesName(site.Target) &&
		presence.Capability.ValidForRevision(presence.Revision) &&
		post.ValidForRevision(presence.Revision)
}

// VerifyRuntimeFactCall authenticates a call-produced mutable fact without
// trusting caller supplied target, actual, or post-state metadata.
func VerifyRuntimeFactCall(w RuntimeFactCallWitness) bool {
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.Site.NamePolicy)
	if fact == "" || !w.Value.Tracked() || w.Site.Tail {
		return false
	}
	if len(w.ChoicePosts) != 0 {
		return verifyFormChoicePosts(w, fact)
	}
	if w.Conditional == nil && !VerifyCallSite(w.Site) {
		return false
	}
	if w.Conditional != nil && w.PostKind != RuntimeFactCallPostGlobalIncrement && (w.PostKind != RuntimeFactCallPostGlobal || !verifyConditionalFormattedPredicate(w.Site, w.Conditional)) {
		return false
	}
	if destination, ok := application.RawFormattedCallDestination(w.Site); ok {
		target, known := w.Site.NamePolicy.Normalize(NameVariables, destination)
		if !known || runtimeFactTargetsOverlap(fact, target) {
			return false
		}
	}
	if w.PostKind == RuntimeFactCallPostStaticPrivate {
		value, ok := StaticPrivateCallPost(w.Site, w.Capability, w.Revision, fact)
		return ok && value == w.Value
	}
	if w.PostKind == RuntimeFactCallPostGlobalIncrement {
		var value Value
		var ok bool
		if w.Conditional != nil {
			value, ok = GlobalIncrementCallPostConditional(w.Site, w.Capability, w.Revision, fact, w.Previous, w.Conditional)
		} else {
			value, ok = GlobalIncrementCallPost(w.Site, w.Capability, w.Revision, fact, w.Previous)
		}
		return ok && value == w.Value
	}
	if w.PostKind == RuntimeFactCallPostGlobalMutatingIncrement {
		value, ok := GlobalIncrementCallPostMutating(w.Site, w.Capability, w.Revision, fact, w.Previous, w.ActualShape)
		return ok && value == w.Value
	}
	if w.PostKind == RuntimeFactCallPostGlobalIncrementResult {
		if w.Input == nil || w.Input.Fact == "" || !w.Input.Value.Constant() || w.Input.Node < 0 || w.Input.Node >= len(w.Input.CFG.Nodes) ||
			!runtimeFactCallContextCompatible(w.Site, w.Input.CFG) || !runtimeCFGStatementMatches(w.Input.CFG, w.Input.Node) ||
			trimSyntaxSpace(w.Input.CFG.Nodes[w.Input.Node].Source, w.Site.SyntaxPolicy) != trimSyntaxSpace(w.Site.Statement, w.Site.SyntaxPolicy) {
			return false
		}
		for _, transition := range w.Input.Transitions {
			if transition.Call != nil && (transition.Call.Input != nil || transition.Call.Conditional != nil) {
				return false
			}
		}
		if !VerifyRuntimeFactLineage(*w.Input) {
			return false
		}
		left, _, operator, assignment := syntax.StatementAssignmentParts(w.Site.Statement, w.Site.SyntaxPolicy)
		if !assignment || operator != "=" || !w.Site.NamePolicy.Equal(NameVariables, strings.TrimSpace(left), fact) {
			return false
		}
		value, ok := GlobalIncrementCallReturn(w.Site, w.Capability, w.Revision, w.Input.Fact, w.Input.Value)
		return ok && value == w.Value
	}
	if w.PostKind == RuntimeFactCallPostGlobalFormal {
		return verifyGlobalFormalCall(w, fact)
	}
	if !w.Revision.Valid() || !w.Post.ValidForRevision(w.Revision) {
		return false
	}
	if !runtimePostTokenContextMatches(w.Post, w.Site.Target, w.Site.Profile, w.Site.ProfileBound(), w.Site.SyntaxPolicy, w.Site.Authority) {
		return false
	}
	if w.Site.Optional {
		if w.PostKind != RuntimeFactCallPostCharacterCount && w.PostKind != RuntimeFactCallPostResource ||
			!verifyOptionalCallPresence(w.Site, w.Post, w.OptionalPresence) ||
			!w.Revision.Matches(w.Post.SourceRevision()) || !w.Revision.Matches(w.OptionalPresence.Revision) {
			return false
		}
	} else if w.OptionalPresence != nil {
		return false
	}
	switch w.PostKind {
	case RuntimeFactCallPostGlobal:
		return w.Post.CertifiesGlobal(w.Site.Target, fact, w.Value)
	case RuntimeFactCallPostRef:
		return w.Post.CertifiesRef(w.Site.Target, w.Parameter, w.Value) &&
			callRefFactWithOwner(w.Site.Actuals, w.Site.FunctionOwner, w.Parameter, w.Site.NamePolicy) == fact
	case RuntimeFactCallPostRefElement:
		return w.Post.CertifiesRefElement(w.Site.Target, w.Parameter, w.Suffix, w.Value) &&
			callRefElementFactWithOwner(w.Site.Actuals, w.Site.FunctionOwner, w.Parameter, w.Suffix, w.Site.NamePolicy) == fact
	case RuntimeFactCallPostCharacterCount:
		return fact == "CHARANUM" && w.Post.CertifiesCharacterCount(w.Site.Target, w.Value)
	case RuntimeFactCallPostResource:
		return strings.HasPrefix(fact, runtimeFactStatePrefix) && w.Post.CertifiesResource(w.Site.Target, fact, w.Value)
	default:
		return false
	}
}

func verifyGlobalFormalCall(w RuntimeFactCallWitness, fact string) bool {
	site := w.Site
	capability := w.Capability
	if site.Optional || site.Authority == nil || capability == nil || !capability.ValidForRevision(w.Revision) ||
		!capability.MatchesName(site.Target) || capability.Profile() != site.Profile ||
		capability.NamePolicyRevision() != site.NamePolicy.Revision() || capability.SyntaxPolicy().Revision() != site.SyntaxPolicy.Revision() ||
		key(site.Command) != "CALL" && key(site.Command) != "CALLF" {
		return false
	}
	current, revision, ok := engine.CurrentCallee(site.Authority, site.Target)
	if !ok || !revision.Matches(w.Revision) || !capability.ValidForSource(current) {
		return false
	}
	target, ok := capability.GlobalFormalBinding(w.Parameter)
	if !ok || fact != target && !(strings.HasSuffix(target, ":0") && fact == strings.TrimSuffix(strings.TrimPrefix(target, runtimeFactArrayPrefix), ":0")) {
		return false
	}
	command, operands := sourceCommandWithPolicy(trimSyntaxSpace(site.Source, site.SyntaxPolicy), site.SyntaxPolicy)
	if command != key(site.Command) {
		return false
	}
	callTarget := sourceTargetWithPolicy(operands, site.NamePolicy)
	trimmed := strings.TrimLeft(operands, " \t,:")
	if callTarget == "" || len(trimmed) < len(callTarget) {
		return false
	}
	parts, ok := engine.CallSiteActualParts(trimmed[len(callTarget):], site.SyntaxPolicy)
	state, valid := capability.StateSnapshot()
	if !ok || !valid || len(parts) != len(state.Parameters) || w.Parameter < 0 || w.Parameter >= len(parts) {
		return false
	}
	for index, part := range parts {
		value, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || index == w.Parameter && w.Value != Constant(value) {
			return false
		}
	}
	return true
}

func canonicalRuntimeFactLineage(name string) string {
	return canonicalRuntimeFactLineageWithPolicy(name, NamePolicy{})
}

func canonicalRuntimeFactLineageWithPolicy(name string, policy NamePolicy) string {
	name = trimSyntaxSpace(name, defaultSyntaxPolicy())
	if len(name) >= len(runtimeFactStatePrefix) && strings.EqualFold(name[:len(runtimeFactStatePrefix)], runtimeFactStatePrefix) {
		return runtimeFactStatePrefix + name[len(runtimeFactStatePrefix):]
	}
	prefix := ""
	if len(name) >= len(runtimeFactArrayPrefix) && strings.EqualFold(name[:len(runtimeFactArrayPrefix)], runtimeFactArrayPrefix) {
		prefix, name = runtimeFactArrayPrefix, name[len(runtimeFactArrayPrefix):]
	}
	normalized, ok := runtimeMutationCanonicalTargetWithPolicy(name, policy)
	if !ok {
		return ""
	}
	return prefix + normalized
}

func callRefFactWithOwner(actuals []CallSiteActual, owner string, parameter int, policies ...NamePolicy) string {
	var policy NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if parameter < 0 || parameter >= len(actuals) {
		return ""
	}
	actual := actuals[parameter]
	switch actual.Kind {
	case CallSiteActualName, CallSiteActualWholeArray:
		return canonicalRuntimeFactLineageWithPolicy(callSiteActualNameForOwner(actual.Name, owner, policy), policy)
	case CallSiteActualElement:
		if actual.Exact {
			return canonicalRuntimeFactLineageWithPolicy(callSiteActualNameForOwner(actual.Name, owner, policy), policy)
		}
	}
	return ""
}

func callRefElementFact(actuals []CallSiteActual, parameter int, suffix string, policies ...NamePolicy) string {
	return callRefElementFactWithOwner(actuals, "", parameter, suffix, policies...)
}

func callRefElementFactWithOwner(actuals []CallSiteActual, owner string, parameter int, suffix string, policies ...NamePolicy) string {
	var policy NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if parameter < 0 || parameter >= len(actuals) || suffix == "" {
		return ""
	}
	actual := actuals[parameter]
	switch actual.Kind {
	case CallSiteActualName, CallSiteActualWholeArray:
		name := callSiteActualNameForOwner(actual.Name, owner, policy)
		return canonicalRuntimeFactLineageWithPolicy(runtimeFactArrayPrefix+name+suffix, policy)
	case CallSiteActualElement:
		if actual.Exact {
			name := callSiteActualNameForOwner(actual.Name, owner, policy)
			return canonicalRuntimeFactLineageWithPolicy(runtimeFactArrayPrefix+name+suffix, policy)
		}
	}
	return ""
}

func callSiteActualNameForOwner(name, owner string, policy NamePolicy) string {
	base, qualifier, ok := storage.SplitQualifiedLocal(trimSyntaxSpace(name, defaultSyntaxPolicy()))
	if !ok || owner == "" ||
		!policy.Equal(NameFunctions, qualifier, owner) {
		return name
	}
	return base
}

func callSiteFactNameForOwner(name, owner string, policy NamePolicy) string {
	if strings.HasPrefix(name, runtimeFactArrayPrefix) {
		base, suffix, indexed := strings.Cut(strings.TrimPrefix(name, runtimeFactArrayPrefix), ":")
		name = runtimeFactArrayPrefix + callSiteActualNameForOwner(base, owner, policy)
		if indexed {
			name += ":" + suffix
		}
		return name
	}
	return callSiteActualNameForOwner(name, owner, policy)
}
