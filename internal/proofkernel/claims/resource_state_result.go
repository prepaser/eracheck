package claims

import "github.com/prepaser/eracheck/internal/proofkernel/resource"

// ResourceStateResultWitness binds a state-dependent resource result to the
// exact source call and generated verifier contract that define it.
type ResourceStateResultWitness struct {
	Source       string
	Engine       EngineProfile
	NamePolicy   NamePolicy
	SyntaxPolicy SyntaxPolicy
	Authority    *CFGAuthority
	Family, Key  string
	Present      bool
	Value        Value
}

// VerifyResourceStateResult independently authenticates one exact resource
// result selected by a literal resource lifecycle state.
func VerifyResourceStateResult(witness ResourceStateResultWitness) bool {
	if witness.Authority != nil && !witness.Authority.SyntaxMatches(witness.SyntaxPolicy) {
		return false
	}
	command, arguments, kind, ok := resource.ParseStateCall(witness.Source, witness.SyntaxPolicy)
	if !ok || len(arguments) == 0 {
		return false
	}
	contract, ok := resource.StateContract(command, kind, witness.Engine, arguments, witness.NamePolicy, witness.SyntaxPolicy, witness.Authority.FunctionAvailability())
	if !ok {
		return false
	}
	return verifyResourceStateResultContract(witness, arguments, contract)
}

func verifyResourceStateResultContract(witness ResourceStateResultWitness, arguments []string, contract Contract) bool {
	if contract.Disposition != "modeled" || contract.ResourceFamily != witness.Family ||
		!validArity(contract.MinArity, contract.MaxArity, len(arguments)) ||
		!stateResultProfileSupported(contract.StateResults.Profiles, witness.Engine) {
		return false
	}
	key, ok := resource.WitnessKey(witness.Family, arguments[0], witness.NamePolicy, witness.SyntaxPolicy, witness.Engine)
	if !ok || key != witness.Key {
		return false
	}
	result := contract.StateResults.Absent
	if witness.Present {
		result = contract.StateResults.Present
	}
	expected, ok := stateResultValue(result)
	return ok && expected == witness.Value
}

func stateResultProfileSupported(profiles StateResultProfiles, engine EngineProfile) bool {
	switch engine {
	case EngineEmueraEM:
		return profiles.EmueraEM
	case EngineEmuera1824:
		return profiles.Emuera1824
	case EngineCommon:
		return profiles.EmueraEM && profiles.Emuera1824
	default:
		return false
	}
}

func stateResultValue(result StateResult) (Value, bool) {
	switch result.Kind {
	case StateResultInteger:
		return Constant(result.Integer), true
	case StateResultString:
		return String(result.String), true
	default:
		return resourceUnknown(), false
	}
}
