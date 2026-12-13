package contracts

import (
	"slices"
	"strings"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func ApplicableVerifierContracts(name string, kind VerifierContractKind, profile pkvalue.EngineProfile, arity int, actualTypes []string) []VerifierContractVariant {
	variants := LookupVerifierContracts(name, kind)
	result := make([]VerifierContractVariant, 0, len(variants))
	var matchedEM, matched1824 bool
	for _, variant := range variants {
		if !VariantAvailable(variant.Availability, profile) || arity < variant.Contract.MinArity ||
			variant.Contract.MaxArity >= 0 && arity > variant.Contract.MaxArity ||
			!ContractArgumentsMatch(variant.Arguments, variant.Contract.MaxArity, arity, actualTypes) {
			continue
		}
		matchedEM = matchedEM || variant.Availability.EmueraEM
		matched1824 = matched1824 || variant.Availability.Emuera1824
		variant.Contract = variant.Contract.ForArity(arity)
		result = append(result, variant)
	}
	if profile != pkvalue.EngineEmueraEM && profile != pkvalue.EngineEmuera1824 && (!matchedEM || !matched1824) {
		return nil
	}
	return result
}

func JoinVerifierContracts(variants []VerifierContractVariant) (Contract, bool) {
	var joined verifierContractReducer
	for _, variant := range variants {
		if !joined.add(variant.Contract) {
			return Contract{}, false
		}
	}
	return joined.value()
}

func VerifierContractForCall(name string, kind VerifierContractKind, profile pkvalue.EngineProfile, arity int) (Contract, bool) {
	variants := LookupVerifierContracts(name, kind)
	var joined verifierContractReducer
	var matchedEM, matched1824 bool
	for _, variant := range variants {
		if !VariantAvailable(variant.Availability, profile) || arity < variant.Contract.MinArity ||
			variant.Contract.MaxArity >= 0 && arity > variant.Contract.MaxArity ||
			!ContractArgumentsMatch(variant.Arguments, variant.Contract.MaxArity, arity, nil) {
			continue
		}
		matchedEM = matchedEM || variant.Availability.EmueraEM
		matched1824 = matched1824 || variant.Availability.Emuera1824
		if !joined.add(variant.Contract.ForArity(arity)) {
			return Contract{}, false
		}
	}
	if profile != pkvalue.EngineEmueraEM && profile != pkvalue.EngineEmuera1824 && (!matchedEM || !matched1824) {
		return Contract{}, false
	}
	return joined.value()
}

func VerifierCommandContract(name string, profile pkvalue.EngineProfile, arity int) (Contract, bool) {
	contract, ok := VerifierContractForCall(name, VerifierCommandKind, profile, arity)
	if ok || len(LookupVerifierContracts(name, VerifierCommandKind)) != 0 {
		return contract, ok
	}
	return VerifierContractForCall(name, VerifierMethodKind, profile, arity)
}

func VerifierMethodContractAnyRuntime(name string, arity int) (Contract, bool) {
	return VerifierContractForAnyRuntime(name, VerifierMethodKind, arity)
}

func VerifierCommandContractAnyRuntime(name string, arity int) (Contract, bool) {
	contract, ok := VerifierContractForAnyRuntime(name, VerifierCommandKind, arity)
	if ok || len(LookupVerifierContracts(name, VerifierCommandKind)) != 0 {
		return contract, ok
	}
	return VerifierContractForAnyRuntime(name, VerifierMethodKind, arity)
}

func VerifierContractForAnyRuntime(name string, kind VerifierContractKind, arity int) (Contract, bool) {
	variants := LookupVerifierContracts(name, kind)
	var joined verifierContractReducer
	for _, variant := range variants {
		if arity < variant.Contract.MinArity || variant.Contract.MaxArity >= 0 && arity > variant.Contract.MaxArity ||
			!ContractArgumentsMatch(variant.Arguments, variant.Contract.MaxArity, arity, nil) {
			continue
		}
		if !joined.add(variant.Contract.ForArity(arity)) {
			return Contract{}, false
		}
	}
	return joined.value()
}

type verifierContractReducer struct {
	contract Contract
	matched  bool
}

func (r *verifierContractReducer) add(next Contract) bool {
	if !r.matched {
		r.contract = next
		r.matched = true
		return true
	}
	joined := &r.contract
	if joined.Effect != next.Effect || joined.ResourceFamily != next.ResourceFamily || joined.Transfer != next.Transfer ||
		joined.ArgumentPolicy != next.ArgumentPolicy || joined.Disposition != next.Disposition || joined.StateResults != next.StateResults ||
		joined.NamedVariable != next.NamedVariable || !slices.Equal(joined.MutationTargets, next.MutationTargets) || !slices.Equal(joined.ResultVariants, next.ResultVariants) ||
		joined.ResultMinArity != next.ResultMinArity || joined.ResultMaxArity != next.ResultMaxArity {
		return false
	}
	joined.MinArity = max(joined.MinArity, next.MinArity)
	if next.MaxArity >= 0 && (joined.MaxArity < 0 || next.MaxArity < joined.MaxArity) {
		joined.MaxArity = next.MaxArity
	}
	if joined.MaxArity >= 0 && joined.MinArity > joined.MaxArity {
		return false
	}
	if joined.Result != next.Result {
		joined.Result = ResultUnknown
		joined.Minimum, joined.Maximum = 0, 0
		return true
	}
	if joined.Result == ResultBounded {
		if next.Minimum < joined.Minimum {
			joined.Minimum = next.Minimum
		}
		if next.Maximum > joined.Maximum {
			joined.Maximum = next.Maximum
		}
	} else if joined.Result == ResultExact && (joined.Minimum != next.Minimum || joined.Maximum != next.Maximum) {
		joined.Result = ResultUnknown
		joined.Minimum, joined.Maximum = 0, 0
	}
	return true
}

func (r verifierContractReducer) value() (Contract, bool) {
	if !r.matched {
		return Contract{}, false
	}
	return r.contract, true
}

func VerifierMethodMetadata(name string) (Contract, bool) {
	return JoinVerifierContractMetadata(LookupVerifierContracts(name, VerifierMethodKind))
}

func VerifierCommandMetadata(name string) (Contract, bool) {
	variants := LookupVerifierContracts(name, VerifierCommandKind)
	if len(variants) != 0 {
		return JoinVerifierContractMetadata(variants)
	}
	return JoinVerifierContractMetadata(LookupVerifierContracts(name, VerifierMethodKind))
}

func JoinVerifierContractMetadata(variants []VerifierContractVariant) (Contract, bool) {
	if len(variants) == 0 {
		return Contract{}, false
	}
	joined := variants[0].Contract
	for _, variant := range variants[1:] {
		contract := variant.Contract
		if joined.Effect != contract.Effect || joined.ResourceFamily != contract.ResourceFamily || joined.Transfer != contract.Transfer ||
			joined.ArgumentPolicy != contract.ArgumentPolicy || joined.Disposition != contract.Disposition || joined.StateResults != contract.StateResults ||
			joined.NamedVariable != contract.NamedVariable || !slices.Equal(joined.MutationTargets, contract.MutationTargets) || !slices.Equal(joined.ResultVariants, contract.ResultVariants) ||
			joined.Result != contract.Result || joined.Minimum != contract.Minimum || joined.Maximum != contract.Maximum ||
			joined.ResultMinArity != contract.ResultMinArity || joined.ResultMaxArity != contract.ResultMaxArity {
			return Contract{}, false
		}
		if contract.MinArity < joined.MinArity {
			joined.MinArity = contract.MinArity
		}
		if joined.MaxArity < 0 || contract.MaxArity < 0 {
			joined.MaxArity = -1
		} else if contract.MaxArity > joined.MaxArity {
			joined.MaxArity = contract.MaxArity
		}
	}
	return joined, true
}

func VariantAvailable(availability ContractAvailability, profile pkvalue.EngineProfile) bool {
	switch profile {
	case pkvalue.EngineEmueraEM:
		return !availability.KnownEmueraEM || availability.EmueraEM
	case pkvalue.EngineEmuera1824:
		return !availability.Known1824 || availability.Emuera1824
	default:
		return (!availability.KnownEmueraEM || availability.EmueraEM) || (!availability.Known1824 || availability.Emuera1824)
	}
}

func ContractArgumentsMatch(arguments []ContractArgument, maxArity, arity int, actualTypes []string) bool {
	if len(arguments) == 0 {
		return true
	}
	for i := arity; i < len(arguments); i++ {
		if !arguments[i].Optional {
			return false
		}
	}
	for i := 0; i < arity && i < len(actualTypes); i++ {
		index := min(i, len(arguments)-1)
		if !ArgumentTypesCompatible(arguments[index].Type, actualTypes[i]) {
			return false
		}
	}
	if arity > len(arguments) && maxArity >= 0 {
		return false
	}
	return true
}

func ArgumentTypesCompatible(expected, actual string) bool {
	expected, actual = strings.ToLower(strings.TrimSpace(expected)), strings.ToLower(strings.TrimSpace(actual))
	if expected == "ref" {
		expected = "variable"
	}
	if expected == "" || actual == "" || expected == "unknown" || expected == "any" {
		return true
	}
	kinds := strings.Split(actual, "|")
	if expected == "variable" {
		for _, kind := range kinds {
			if kind == "variable" {
				return true
			}
		}
		return false
	}
	matched := false
	for _, kind := range kinds {
		if kind == "unknown" {
			return false
		}
		matched = matched || kind == expected
	}
	return matched
}
