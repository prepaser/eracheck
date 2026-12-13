package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func (v runtimeFactLineageVerifier) VerifyCharacterObservation(at int, fact string) bool {
	if v.proof == nil || at < 0 || at >= len(v.nodes) {
		return false
	}
	node := v.nodes[at]
	witness := v.RuntimeFactStatementPreserveTransition(at, node, flowcfg.CfgNodeIR(node), fact)
	selector, variable, valid := pklineage.RuntimeCharacterObservationSelector(witness.Source, fact, v.proof.NamePolicy)
	if variable {
		if !valid {
			return false
		}
		state, reached := v.states.Reader(at)
		if !reached {
			return false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(selector))
		if !found || !value.IsConstant() {
			return false
		}
		binding, certified := v.RuntimeSelectorBinding(at, fact, selector, value)
		if !certified {
			return false
		}
		witness.Selector = &binding
		witness.SourceNode, witness.SourceDigest = at, binding.SourceDigest
	} else if floweval.RuntimeCharacterImplicit(fact, v.proof.NamePolicy) {
		literal, found, valid := pklineage.RuntimeCharacterLiteralSelector(witness.Source, v.proof.NamePolicy)
		if found {
			if !valid {
				return false
			}
			state, reached := v.states.Reader(at)
			if !reached {
				return false
			}
			target, known := state.LookupFact(flowstate.NewFactKey("TARGET"))
			if !known || !target.IsConstant() || target.Min != literal {
				return false
			}
			binding, certified := v.RuntimeSelectorBinding(at, fact, "TARGET", target)
			if !certified {
				return false
			}
			witness.Selector = &binding
			witness.SourceNode, witness.SourceDigest = at, binding.SourceDigest
		}
	}
	ok := pklineage.VerifyCharacterObservation(witness)
	return ok
}

func (v runtimeFactLineageVerifier) AttachRuntimeCharacterSelector(at int, fact string, witness *pklineage.RuntimeStatementPreservationWitness) bool {
	if !floweval.RuntimeCharacterImplicit(fact, v.proof.NamePolicy) {
		return true
	}
	selector, variable, valid := pklineage.RuntimeCharacterVariableSelector(witness.Source, v.proof.NamePolicy)
	if variable {
		if !valid {
			return false
		}
		state, reached := v.states.Reader(at)
		if !reached {
			return false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(selector))
		if !found || !value.IsConstant() {
			return false
		}
		binding, certified := v.RuntimeSelectorBinding(at, fact, selector, value)
		if !certified {
			return false
		}
		witness.Selector = &binding
		witness.SourceNode, witness.SourceDigest = at, binding.SourceDigest
		return true
	}
	literal, found, valid := pklineage.RuntimeCharacterLiteralSelector(witness.Source, v.proof.NamePolicy)
	if !found {
		return valid
	}
	if !valid {
		return false
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return false
	}
	value, known := state.LookupFact(flowstate.NewFactKey("TARGET"))
	if !known || !value.IsConstant() || value.Min != literal {
		return false
	}
	binding, certified := v.RuntimeSelectorBinding(at, fact, "TARGET", value)
	if !certified {
		return false
	}
	witness.Selector = &binding
	witness.SourceNode, witness.SourceDigest = at, binding.SourceDigest
	return true
}
