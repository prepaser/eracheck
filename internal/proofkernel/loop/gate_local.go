package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func AuthenticateReturnRegionsFromSource(src *Source, functionName string) ReturnRegionsGate {
	if src == nil {
		return ReturnRegionsGate{}
	}
	wanted, ok := src.NamePolicy.Normalize(policy.NameFunctions, functionName)
	if !ok || wanted == "" {
		return ReturnRegionsGate{}
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.returnGateKnown[wanted] {
		return src.returnGates[wanted]
	}
	var gate ReturnRegionsGate
	if snapshot, ok := source.InspectFileFunctionSnapshot(src.identity, src.lines, wanted, src.NamePolicy); ok {
		gate = AuthenticateReturnRegions(snapshot)
	}
	if src.returnGates == nil {
		src.returnGates = map[string]ReturnRegionsGate{}
		src.returnGateKnown = map[string]bool{}
	}
	src.returnGateKnown[wanted] = true
	if gate.Valid() {
		src.returnGates[wanted] = gate
	}
	return gate
}

func AuthenticateReturnRegionsFromSourceSet(src *Source) map[string]ReturnRegionsGate {
	if src == nil {
		return nil
	}
	counts := map[string]int{}
	for _, line := range src.lines {
		text := strings.TrimSpace(line.Text)
		if !line.Active || len(text) <= 1 || text[0] != '@' {
			continue
		}
		name, _, ok := syntax.SignatureHeader(text)
		if ok {
			if name, ok := src.NamePolicy.NormalizeDefinition(policy.NameFunctions, name); ok {
				counts[name]++
			}
		}
	}
	result := map[string]ReturnRegionsGate{}
	for name, count := range counts {
		if count == 1 {
			if gate := AuthenticateReturnRegionsFromSource(src, name); gate.Valid() {
				result[name] = gate
			}
		}
	}
	return result
}
