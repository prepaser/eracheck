package engine

import (
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type summaryPostKind uint8

const (
	summaryPostGlobal summaryPostKind = iota + 1
	summaryPostRef
	summaryPostRefElement
	summaryPostCharacterCount
	summaryPostResource
)

// SummaryPostToken is issued only from independently verified summary state.
// Its fields remain opaque so callers cannot manufacture certified posts.
type SummaryPostToken struct {
	function       string
	policy         policy2.NamePolicy
	profile        value2.EngineProfile
	syntax         string
	identity       string
	sourceHash     [32]byte
	contextHash    [32]byte
	contextCatalog bool
	seal           [32]byte
	kind           summaryPostKind
	name           string
	parameter      int
	suffix         string
	value          value2.Value
	proof          evidence.SummaryPostProof
}

func (t SummaryPostToken) CertifiesGlobal(function, name string, value value2.Value) bool {
	return t.valid() && t.policy.Equal(policy2.NameFunctions, t.function, function) && t.kind == summaryPostGlobal &&
		t.name == canonicalSummaryGlobalWithPolicy(name, t.policy) && t.value == value
}

type summaryGlobalPost struct {
	name  string
	value value2.Value
}

// CertifiedGlobalPosts checks a batch against source-bound post tokens.
func CertifiedGlobalPosts(tokens []SummaryPostToken, function string, posts map[string]value2.Value) map[string]bool {
	result := make(map[string]bool)
	if len(posts) == 0 {
		return result
	}
	byPolicy := make(map[policy2.NamePolicy]map[summaryGlobalPost]struct{})
	for _, token := range tokens {
		if token.kind != summaryPostGlobal || !token.policy.Equal(policy2.NameFunctions, token.function, function) || !token.valid() {
			continue
		}
		group := byPolicy[token.policy]
		if group == nil {
			group = make(map[summaryGlobalPost]struct{})
			byPolicy[token.policy] = group
		}
		group[summaryGlobalPost{name: token.name, value: token.value}] = struct{}{}
	}
	for name, value := range posts {
		for policy, group := range byPolicy {
			key := summaryGlobalPost{name: canonicalSummaryGlobalWithPolicy(name, policy), value: value}
			if _, ok := group[key]; ok {
				result[name] = true
				break
			}
		}
	}
	return result
}

type summaryPostKey struct {
	kind      summaryPostKind
	name      string
	parameter int
	suffix    string
	value     value2.Value
}

type SummaryPostIndex struct {
	posts   map[summaryPostKey]struct{}
	globals map[policy2.NamePolicy]map[summaryGlobalPost]struct{}
}

type summaryPostIndexContext struct {
	identity       string
	sourceHash     [32]byte
	contextHash    [32]byte
	contextCatalog bool
	policy         string
	syntax         string
	profile        value2.EngineProfile
}

func (v SummaryVerification) PostIndex(function string) SummaryPostIndex {
	tokens, context, capability := v.PostTokens, v.postContext, v.Capability
	index := SummaryPostIndex{posts: make(map[summaryPostKey]struct{}), globals: make(map[policy2.NamePolicy]map[summaryGlobalPost]struct{})}
	if context == nil || capability != nil && !capability.Valid() {
		return index
	}
	for _, token := range tokens {
		if !token.valid() || !token.policy.Equal(policy2.NameFunctions, token.function, function) {
			continue
		}
		if token.identity != context.identity || token.sourceHash != context.sourceHash || token.contextHash != context.contextHash ||
			token.contextCatalog != context.contextCatalog || token.policy.Revision() != context.policy || token.syntax != context.syntax || token.profile != context.profile {
			continue
		}
		if capability != nil && (token.policy.Revision() != capability.policyRevision || token.profile != capability.Profile() ||
			token.syntax != capability.syntaxRevision || token.identity != capability.identity ||
			token.sourceHash != capability.sourceHash || token.contextHash != capability.contextHash || token.contextCatalog != capability.contextCatalog) {
			continue
		}
		if token.kind == summaryPostGlobal {
			group := index.globals[token.policy]
			if group == nil {
				group = make(map[summaryGlobalPost]struct{})
				index.globals[token.policy] = group
			}
			group[summaryGlobalPost{name: token.name, value: token.value}] = struct{}{}
			continue
		}
		index.posts[summaryPostKey{kind: token.kind, name: token.name, parameter: token.parameter, suffix: token.suffix, value: token.value}] = struct{}{}
	}
	return index
}

func (i SummaryPostIndex) Global(name string, value value2.Value) bool {
	for policy, group := range i.globals {
		if _, ok := group[summaryGlobalPost{name: canonicalSummaryGlobalWithPolicy(name, policy), value: value}]; ok {
			return true
		}
	}
	return false
}

func (i SummaryPostIndex) Ref(parameter int, value value2.Value) bool {
	_, ok := i.posts[summaryPostKey{kind: summaryPostRef, parameter: parameter, value: value}]
	return ok
}

func (i SummaryPostIndex) RefElement(parameter int, suffix string, value value2.Value) bool {
	_, ok := i.posts[summaryPostKey{kind: summaryPostRefElement, parameter: parameter, suffix: suffix, value: value}]
	return ok
}

func (i SummaryPostIndex) CharacterCount(value value2.Value) bool {
	_, ok := i.posts[summaryPostKey{kind: summaryPostCharacterCount, value: value}]
	return ok
}

func (i SummaryPostIndex) Resource(name string, value value2.Value) bool {
	_, ok := i.posts[summaryPostKey{kind: summaryPostResource, name: name, value: value}]
	return ok
}

func (t SummaryPostToken) CertifiesRef(function string, parameter int, value value2.Value) bool {
	return t.valid() && t.policy.Equal(policy2.NameFunctions, t.function, function) && t.kind == summaryPostRef &&
		t.parameter == parameter && t.value == value
}

func (t SummaryPostToken) CertifiesRefElement(function string, parameter int, suffix string, value value2.Value) bool {
	return t.valid() && t.policy.Equal(policy2.NameFunctions, t.function, function) && t.kind == summaryPostRefElement &&
		t.parameter == parameter && t.suffix == suffix && t.value == value
}

func (t SummaryPostToken) CertifiesCharacterCount(function string, value value2.Value) bool {
	return t.valid() && t.policy.Equal(policy2.NameFunctions, t.function, function) && t.kind == summaryPostCharacterCount && t.value == value
}

func (t SummaryPostToken) CertifiesResource(function, name string, value value2.Value) bool {
	return t.valid() && t.policy.Equal(policy2.NameFunctions, t.function, function) && t.kind == summaryPostResource &&
		t.name == name && t.value == value
}

// PostProof returns the source-bound projection for consumers that do not
// need the proofkernel summary implementation.
func (t SummaryPostToken) PostProof() evidence.SummaryPostProof { return t.proof }

func summaryPostTokens(
	function SummaryFunction,
	state summaryState,
	refs map[int]bool,
	refElements map[int]map[string]bool,
	globals map[string]bool,
	character bool,
	resources map[string]bool,
	revision source.Revision,
) []SummaryPostToken {
	if len(refs) == 0 && len(refElements) == 0 && len(globals) == 0 && !character && len(resources) == 0 {
		return nil
	}
	var tokens []SummaryPostToken
	contextHash, contextCatalog := summaryFunctionContextHash(function), summaryFunctionCatalog(function) != nil
	policy := function.NamePolicy
	name := summaryFunctionDefinitionKey(function)
	sourceHash := summarySourceRevisionHash(revision)
	for parameter := range refs {
		tokens = append(tokens, SummaryPostToken{
			function: name, policy: policy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: sourceHash,
			contextHash: contextHash, contextCatalog: contextCatalog,
			kind: summaryPostRef, parameter: parameter, value: state.refValues[parameter],
		})
	}
	for parameter, suffixes := range refElements {
		for suffix := range suffixes {
			tokens = append(tokens, SummaryPostToken{
				function: name, policy: policy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: sourceHash,
				contextHash: contextHash, contextCatalog: contextCatalog,
				kind: summaryPostRefElement, parameter: parameter,
				suffix: suffix, value: state.refElements[parameter][suffix],
			})
		}
	}
	for target := range globals {
		tokens = append(tokens, SummaryPostToken{
			function: name, policy: policy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: sourceHash,
			contextHash: contextHash, contextCatalog: contextCatalog,
			kind: summaryPostGlobal,
			name: canonicalSummaryGlobalWithPolicy(target, policy), value: state.globalValues[target],
		})
	}
	if character {
		tokens = append(tokens, SummaryPostToken{
			function: name, policy: policy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: sourceHash,
			contextHash: contextHash, contextCatalog: contextCatalog,
			kind: summaryPostCharacterCount, value: state.characterCount,
		})
	}
	for target := range resources {
		tokens = append(tokens, SummaryPostToken{
			function: name, policy: policy, profile: function.Profile, syntax: function.SyntaxPolicy.Revision(), identity: revision.Identity, sourceHash: sourceHash,
			contextHash: contextHash, contextCatalog: contextCatalog,
			kind: summaryPostResource,
			name: target, value: state.resources[target],
		})
	}
	for index := range tokens {
		tokens[index].proof, _ = evidence.IssueSummaryPostProof(evidence.SummaryPostProofInput{
			Function: tokens[index].function, SourceSHA256: hex.EncodeToString(tokens[index].sourceHash[:]),
			PolicyRevision: tokens[index].policy.Revision(), SyntaxRevision: tokens[index].syntax,
			Profile: uint8(tokens[index].profile), Kind: uint8(tokens[index].kind), Name: tokens[index].name,
			Parameter: tokens[index].parameter, Suffix: tokens[index].suffix,
			ValueSHA256: summaryPostValueDigest(tokens[index].value), ContextSHA256: hex.EncodeToString(tokens[index].contextHash[:]),
		})
		tokens[index].seal = summaryPostTokenSeal(tokens[index])
	}
	return tokens
}

func summaryPostValueDigest(value value2.Value) string {
	h := evidence.NewDigest()
	writeSummaryHashValue(h, value)
	return hex.EncodeToString(h.Sum(nil))
}

func canonicalSummaryGlobalWithPolicy(name string, policy policy2.NamePolicy) string {
	return canonicalRuntimeFactLineageWithPolicy(name, policy)
}
