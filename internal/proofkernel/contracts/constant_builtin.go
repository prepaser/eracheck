package contracts

import "github.com/prepaser/eracheck/internal/proofkernel/value"

func ConstantIntegerBuiltin(name string, profile value.EngineProfile, arity int) bool {
	switch name {
	case "ABS", "SIGN", "POWER", "GETBIT", "MAX", "MIN", "LIMIT", "INRANGE", "SQRT":
	default:
		return false
	}
	contract, ok := VerifierContractForCall(name, VerifierMethodKind, profile, arity)
	return ok && contract.Disposition == "modeled"
}
