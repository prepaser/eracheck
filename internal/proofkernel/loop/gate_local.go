package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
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
