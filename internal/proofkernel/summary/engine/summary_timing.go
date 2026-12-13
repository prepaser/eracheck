package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"slices"
	"sort"
	"strings"
	"time"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type SummaryTimings struct {
	Compile, Solve, Certify, CapabilityImport time.Duration
}

func summaryTimingStart(timings *SummaryTimings) time.Time {
	if timings == nil {
		return time.Time{}
	}
	return time.Now()
}

func VerifySummaryClaims(functions []SummaryFunction, external map[string]*SummaryCapability) map[string]SummaryVerification {
	return VerifySummaryClaimsMeasured(functions, external, nil)
}

func VerifySummaryClaimsMeasured(functions []SummaryFunction, external map[string]*SummaryCapability, timings *SummaryTimings) map[string]SummaryVerification {
	verification, _, _ := VerifySummaryClaimsWithRevisionsMeasured(functions, external, timings)
	return verification
}

// VerifySummaryClaimsWithRevisionsMeasured returns revisions suitable for caller
// publication. When reuse is unsafe, it preserves the caller's publication revision
// while issued capabilities still bind the kernel's authenticated source.
func VerifySummaryClaimsWithRevisionsMeasured(
	functions []SummaryFunction,
	external map[string]*SummaryCapability,
	timings *SummaryTimings,
) (map[string]SummaryVerification, map[string]source.Revision, bool) {
	started := summaryTimingStart(timings)
	if !sameSummaryPolicies(functions) || !summaryInputsBound(functions) {
		rejected := make(map[string]SummaryVerification, len(functions))
		for _, function := range functions {
			name, _ := function.NamePolicy.Normalize(policy.NameFunctions, function.Name)
			rejected[name] = SummaryVerification{}
		}
		return rejected, summaryPublicationRevisions(functions, external), false
	}
	bound := append([]SummaryFunction(nil), functions...)
	for index := range bound {
		bound[index].CFG.Nodes = append([]graph.Node(nil), bound[index].CFG.Nodes...)
	}
	type authorityKey struct {
		catalog *graph.Context
		profile value.EngineProfile
	}
	authorities := map[authorityKey]*graph.CFGAuthority{}
	for index := range bound {
		bound[index] = normalizeSummaryParameterMetadata(bound[index])
		function := &bound[index]
		if function.RequireSourceDeclarations {
			key := authorityKey{function.Context, function.Profile}
			authority := authorities[key]
			if authority == nil {
				authority = NewCFGAuthorityWithSyntax(function.Context, nil, function.SyntaxPolicy, function.Profile)
				authorities[key] = authority
			}
			function.CFG.Authority = authority
			function.CFG.Profile = function.Profile
		}
	}
	reusable := summaryRevisionNormalizationStable(bound) && summarySourceFieldsStableAfterCompile(bound)
	contextRevision := SummaryContextRevision(bound, external)
	for index := range bound {
		bound[index].ContextRevision = contextRevision
	}
	nameCounts := make(map[string]int, len(bound))
	for _, function := range bound {
		name, _ := function.NamePolicy.Normalize(policy.NameFunctions, function.Name)
		if name == "" && !function.NamePolicy.Configured {
			name = key(function.Name)
		}
		nameCounts[name]++
	}
	if reusable {
		for _, count := range nameCounts {
			if count != 1 {
				reusable = false
				break
			}
		}
	}
	var publicationRevisions map[string]source.Revision
	if !reusable {
		publicationRevisions = summaryPublicationRevisions(functions, external)
	}
	verification := newSummaryVerificationTimed(bound, external, timings)
	authenticatedRevisions := make(map[string]source.Revision, len(bound))
	for _, function := range bound {
		name, _ := function.NamePolicy.Normalize(policy.NameFunctions, function.Name)
		if name == "" && !function.NamePolicy.Configured {
			name = key(function.Name)
		}
		if nameCounts[name] == 1 {
			authenticatedRevisions[name] = SummaryFunctionRevision(function)
		}
	}
	if reusable {
		publicationRevisions = authenticatedRevisions
	}
	verification.sourceRevisions = authenticatedRevisions
	if timings != nil {
		timings.Compile += time.Since(started)
		started = time.Now()
	}
	verification.solve(bound)
	if timings != nil {
		timings.Solve += time.Since(started)
		started = time.Now()
	}
	result := verification.certify(bound)
	if timings != nil {
		timings.Certify += time.Since(started)
	}
	return result, publicationRevisions, reusable
}

func summaryInputsBound(functions []SummaryFunction) bool {
	for _, function := range functions {
		if function.CFG.NamePolicy.Revision() != function.NamePolicy.Revision() ||
			function.CFG.SyntaxPolicy.Revision() != function.SyntaxPolicy.Revision() ||
			function.CFG.Profile != function.Profile {
			return false
		}
		if len(function.SourceLines) == 0 && function.SourceLineCount == 0 && function.DefinitionEndLine == 0 {
			continue
		}
		declarations, complete := summaryFunctionSourceDeclarations(function)
		if !complete {
			return false
		}
		function = normalizeSummaryParameterMetadata(function)
		function.Declarations = make([]string, len(declarations))
		for index, declaration := range declarations {
			function.Declarations[index] = declaration.Source
		}
		if !verifySummarySignature(function) {
			return false
		}
	}
	return true
}

func sameSummaryPolicies(functions []SummaryFunction) bool {
	if len(functions) == 0 {
		return true
	}
	first := functions[0]
	names, syntax := first.NamePolicy.Revision(), first.SyntaxPolicy.Revision()
	for _, function := range functions[1:] {
		if function.NamePolicy.Revision() != names || function.SyntaxPolicy.Revision() != syntax || function.Profile != first.Profile || function.Debug != first.Debug {
			return false
		}
	}
	return true
}

func summarySourceFieldsStableAfterCompile(functions []SummaryFunction) bool {
	for _, function := range functions {
		for _, node := range function.CFG.Nodes {
			if strings.TrimSpace(node.Source) != node.Source {
				return false
			}
		}
	}
	return true
}

func summaryPublicationRevisions(
	functions []SummaryFunction,
	external map[string]*SummaryCapability,
) map[string]source.Revision {
	contextRevision := SummaryContextRevision(functions, external)
	counts := make(map[string]int, len(functions))
	for _, function := range functions {
		counts[key(function.Name)]++
	}
	revisions := make(map[string]source.Revision, len(functions))
	for _, function := range functions {
		if counts[key(function.Name)] != 1 {
			continue
		}
		function.ContextRevision = contextRevision
		revisions[function.Name] = SummaryFunctionRevision(function)
	}
	return revisions
}

func summaryRevisionNormalizationStable(functions []SummaryFunction) bool {
	for _, function := range functions {
		next := normalizeSummaryParameterMetadata(function)
		if !slices.Equal(function.ParameterTargets, next.ParameterTargets) ||
			!slices.Equal(function.ParameterDefaults, next.ParameterDefaults) ||
			!slices.Equal(function.ParameterOptional, next.ParameterOptional) {
			return false
		}
	}
	return true
}

func (c *summaryVerificationContext) sourceRevision(function SummaryFunction) source.Revision {
	if revision, ok := c.sourceRevisions[c.functionKey(function.Name)]; ok {
		return revision
	}
	return SummaryFunctionRevision(function)
}

func (context *summaryVerificationContext) importCapabilities(functions []SummaryFunction, external map[string]*SummaryCapability, timings *SummaryTimings) {
	started := summaryTimingStart(timings)
	if sameSummaryProfile(functions) {
		localNames := make(map[string]bool, len(functions))
		for _, function := range functions {
			if name := context.functionKey(function.Name); name != "" {
				localNames[name] = true
			}
		}
		names := make([]string, 0, len(external))
		for name := range external {
			names = append(names, name)
		}
		sort.Strings(names)
		groups := make(map[string][]string, len(names))
		for _, name := range names {
			normalized := context.functionKey(name)
			if normalized == "" || localNames[normalized] {
				continue
			}
			groups[normalized] = append(groups[normalized], name)
		}
		normalizedNames := make([]string, 0, len(groups))
		for normalized := range groups {
			normalizedNames = append(normalizedNames, normalized)
		}
		sort.Strings(normalizedNames)
		for _, normalized := range normalizedNames {
			aliases := groups[normalized]
			if len(aliases) != 1 {
				continue
			}
			name := aliases[0]
			capability := external[name]
			if len(functions) > 0 && (capability == nil || capability.Profile() != functions[0].Profile || capability.Debug() != functions[0].Debug ||
				capability.policyRevision != functions[0].NamePolicy.Revision() || capability.syntaxRevision != functions[0].SyntaxPolicy.Revision()) {
				continue
			}
			if state, ok := externalCapabilityState(name, capability, context.expressions); ok {
				context.states[normalized] = state
			}
		}
	}
	if timings != nil {
		timings.CapabilityImport += time.Since(started)
	}
}

func sameSummaryProfile(functions []SummaryFunction) bool {
	if len(functions) < 2 {
		return true
	}
	profile, debug := functions[0].Profile, functions[0].Debug
	for _, function := range functions[1:] {
		if function.Profile != profile || function.Debug != debug {
			return false
		}
	}
	return true
}
