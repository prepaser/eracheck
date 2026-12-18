package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

type FormCallInput struct {
	Node     int
	Target   string
	Facts    []FormFact
	Token    lineage.SummaryPreservationToken
	Revision lineage.SummarySourceRevision
}

// IssueFormCallSequence verifies independent assignments and calls in source
// order. Unverified effects and paths that bypass writes discard the accumulated facts. The general
// lineage verifier handles any target this pass cannot establish.
func IssueFormCallSequence(source CFGCertificate, calls []FormCallInput) []*FormTargetProof {
	proofs := make([]*FormTargetProof, len(calls))
	owner, ok := application.CallSiteFunctionOwner(source.FunctionIdentity, source.NamePolicy)
	if !ok || !source.NamePolicy.ForSourceNamesKnown() || !validEngineProfile(source.Profile) {
		return proofs
	}
	steps := lineage.LinearFactSteps(source)
	if len(steps) == 0 {
		return proofs
	}
	identity := formSourceHash(source)
	known := make(map[string]Value)
	next := 0
	for j, call := range calls {
		if call.Node < next || call.Node >= len(steps) {
			return proofs
		}
		for ; next < call.Node; next++ {
			step := steps[next]
			if !step.Follows || !step.Preserves {
				clear(known)
			}
			if step.Fact != "" {
				key := ordinaryFormKey(step.Fact)
				if step.Value.Tracked() {
					known[key] = step.Value
				} else {
					delete(known, key)
				}
			}
		}
		next++
		if !steps[call.Node].Follows || !knownFormReads(known, call.Facts) {
			clear(known)
			continue
		}
		text := source.Nodes[call.Node].Source
		command, _ := cfg.CommandWithPolicy(text, source.SyntaxPolicy)
		plan := contracts.ExecutionFor(command)
		if plan.Call != contracts.CallForm && plan.Call != contracts.CallStatic || plan.TailCall || plan.ConditionalCall {
			clear(known)
			continue
		}
		var proof *FormTargetProof
		if plan.Call == contracts.CallForm {
			w := FormTargetWitness{CFG: source, Node: call.Node, Profile: source.Profile, Target: call.Target, Facts: call.Facts}
			proof = sealFormTarget(w, identity)
			proofs[j] = proof
			if source.ClosedProfile && plan.OptionalCall && lineage.CertifiesAbsentOptionalFormCallPreserves(text, source.Authority, source.NamePolicy, source.SyntaxPolicy, source.Profile, call.Target, proof, identity, call.Node, source.FunctionIdentity, nil) {
				continue
			}
		}
		site := application.CallSiteWitness{Source: text, Command: command, Target: call.Target, Optional: plan.OptionalCall,
			Form: proof, FunctionIdentity: source.FunctionIdentity, FunctionOwner: owner, Authority: source.Authority,
			NamePolicy: source.NamePolicy, SyntaxPolicy: source.SyntaxPolicy, Profile: source.Profile}
		site.BindProfile()
		if !lineage.PreservesOrdinaryVariables(site, call.Token, call.Revision) {
			clear(known)
		}
	}
	return proofs
}

func ordinaryFormKey(name string) string {
	if loc := storage.ParseFact(name); loc.IsZeroElement() {
		return loc.Base
	}
	return name
}

func knownFormReads(known map[string]Value, facts []FormFact) bool {
	for _, fact := range facts {
		if !fact.Present || !fact.Value.Tracked() || known[ordinaryFormKey(fact.Name)] != fact.Value {
			return false
		}
	}
	return true
}
