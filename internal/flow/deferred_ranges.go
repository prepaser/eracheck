package flow

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (p *projectIR) PrepareReturnRegionGates() {
	if p == nil || len(p.returnRegionPlans) == 0 {
		return
	}
	requests := make(map[string][]string)
	for name := range p.returnRegionPlans {
		function, ok := p.functions[name]
		if !ok || !function.Definite || function.Ambiguous || function.Duplicate {
			continue
		}
		requests[function.At.File] = append(requests[function.At.File], name)
	}
	for _, source := range p.loadedSources {
		names := requests[source.Path]
		if len(names) == 0 {
			continue
		}
		view := &flowcertificate.ForSourceView{File: source, FilePolicy: p.namePolicy, Context: p.VerificationContext()}
		view.Compile()
		if view.Compiled == nil {
			continue
		}
		headers := make(map[uint32]uint64, len(names))
		for _, name := range names {
			headers[uint32(p.functions[name].At.Line)] = 0
		}
		for _, line := range source.Lines {
			if _, requested := headers[line.Line]; requested && line.Analyze {
				headers[line.Line] = uint64(line.Statement)
			}
		}
		for _, name := range names {
			normalizedName, nameOK := p.namePolicy.Normalize(pkpolicy.NameFunctions, name)
			if !nameOK || normalizedName == "" {
				continue
			}
			identity := proofloop.ReturnRegionIdentity{File: source.Path, Name: normalizedName, Snapshot: view.Compiled.Digest(), Statement: headers[uint32(p.functions[name].At.Line)]}
			if gate, ok := view.Compiled.ProjectReturnRegionGate(name); ok && gate.ValidForIdentity(identity) {
				p.returnRegionGates[flowir.StateName(p.namePolicy, pkpolicy.NameFunctions, name)] = gate
				planKey := flowir.StateName(p.namePolicy, pkpolicy.NameFunctions, name)
				plan := p.returnRegionPlans[planKey]
				if plan == nil {
					plan = &flowproof.ReturnRegionPlan{}
					p.returnRegionPlans[planKey] = plan
				}
				plan.Identity = identity
			}
		}
	}
}

// resolveDeferredForRanges is deliberately run after function summaries have
// been certified.  Range checking can therefore use a source-bound return
// capability without retaining a second CFG or trusting a caller claim.
func (p *projectIR) ResolveDeferredForRanges(_ map[string]flowir.Body, gates map[string]proofloop.ReturnRegionsGate) {
	if p == nil || p.result == nil {
		return
	}
	deferred := p.result.DeferredForRanges
	p.result.DeferredForRanges = nil
	var active *flowcertificate.ForSourceView
	release := func() {
		if active != nil {
			active.Compiled, active.Attempted = nil, false
		}
	}
	defer release()
	for _, pending := range deferred {
		if source := pending.Claim.ForRange.Source; source != active {
			release()
			active = source
		}
		status, witness := flowproof.AssessDeferredRange(pending.Claim, p.returnRegionPlans, gates)
		if status != proofloop.RangeAccessSafe {
			if status == proofloop.RangeAccessRisk {
				pending.Claim.ReturnRegion = witness
			}
			pending.Claim.RangeExecution = nil
			flowproof.AddProofClaim(p.result, pending.At, pending.Claim)
		} else {
			flowproof.RecordCertifiedRangeSafe(p.result, pending.At, pending.Claim)
		}
	}
}
