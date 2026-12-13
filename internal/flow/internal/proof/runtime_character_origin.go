package proof

import (
	character "github.com/prepaser/eracheck/internal/proofkernel/character"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func (v runtimeFactLineageVerifier) VerifyCharacterOrigin(at int, value flowvalue.Value) bool {
	if !value.IsConstant() {
		return false
	}
	for index := at - 1; index >= 0; index-- {
		disposition, previous := v.VerifyCharacterOriginNode(index, v.nodes[index], value)
		switch disposition {
		case runtimeOriginContinues:
			continue
		case runtimeOriginRejected:
			return false
		case runtimeOriginAccepted:
			return true
		case runtimeOriginPrevious:
			return v.VerifyOrigin(index, "CHARANUM", previous)
		default:
			return false
		}
	}
	base, ok := flowvalue.AbstractLookup(v.initial, "CHARANUM")
	return ok && flowvalue.SameProofValue(base, value)
}

func (v runtimeFactLineageVerifier) VerifyCharacterOriginNode(
	index int,
	node flowcfg.Node,
	value flowvalue.Value,
) (runtimeOriginDisposition, flowvalue.Value) {
	if lineage, call := runtimeFactCallLineage(node, "CHARANUM", value, v.effects, v.invocations, v.proof); call {
		switch lineage {
		case runtimeFactCallPreserves:
			return runtimeOriginContinues, flowvalue.Unknown()
		case runtimeFactCallProduces:
			return runtimeOriginAccepted, flowvalue.Unknown()
		default:
			return runtimeOriginRejected, flowvalue.Unknown()
		}
	}
	if runtimeFactOriginBarrier(node) {
		return runtimeOriginRejected, flowvalue.Unknown()
	}
	if !floweval.MutatesCharacterState(node.Command()) {
		return runtimeOriginContinues, flowvalue.Unknown()
	}
	previous, terminal, ok := v.VerifyCharacterTransition(index, node, value)
	if !ok {
		return runtimeOriginRejected, flowvalue.Unknown()
	}
	if terminal {
		return runtimeOriginAccepted, flowvalue.Unknown()
	}
	return runtimeOriginPrevious, previous
}

func (v runtimeFactLineageVerifier) VerifyCharacterTransition(
	index int,
	node flowcfg.Node,
	value flowvalue.Value,
) (flowvalue.Value, bool, bool) {
	reset := node.Command() == "DELALLCHARA"
	previous := flowvalue.Unknown()
	if !reset {
		state, reached := v.states.Reader(index)
		if !reached {
			return flowvalue.Unknown(), false, false
		}
		var known bool
		previous, known = state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		if !known || !previous.IsConstant() {
			return flowvalue.Unknown(), false, false
		}
	}
	if node.Command() == "ADDDEFCHARA" {
		effect, ok := flowcfg.CfgNodeIR(node).RuntimeEffect(0, model.RuntimeEffectCharacter)
		if !ok || effect.Operation != model.RuntimeEffectDefaultCharacter || effect.Status != model.RuntimeEffectCertified ||
			effect.CharacterDelta < 1 || effect.CharacterDelta > 2 {
			return flowvalue.Unknown(), false, false
		}
	}
	verified := character.VerifyCharacterCount(character.CharacterCountWitness{
		Source: v.proof.Source(flowcfg.CfgNodeIR(node)), Previous: flowcertificate.KernelProofValue(previous),
		Value: flowcertificate.KernelProofValue(value), Catalog: v.proof.Catalog, GameBase: v.proof.GameBase,
	})
	return previous, reset, verified
}
