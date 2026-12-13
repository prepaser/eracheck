package contracts

import (
	"reflect"
	"slices"
	"testing"
)

func TestContractReducersMatchSliceJoinForGeneratedRegistry(t *testing.T) {
	names := make(map[string]int)
	for name, variants := range MethodVerifierContractOverloads {
		names[name] = max(names[name], maxContractArity(variants))
	}
	for name, variants := range CommandVerifierContractOverloads {
		names[name] = max(names[name], maxContractArity(variants))
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	slices.Sort(ordered)
	profiles := []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824}

	for _, name := range ordered {
		for arity := 0; arity <= names[name]; arity++ {
			for _, kind := range []VerifierContractKind{VerifierMethodKind, VerifierCommandKind} {
				want, wantOK := legacyVerifierContractForAnyRuntime(name, kind, arity)
				got, gotOK := VerifierContractForAnyRuntime(name, kind, arity)
				if gotOK != wantOK || !reflect.DeepEqual(got, want) {
					t.Fatalf("any-runtime reducer differs for %s kind=%d arity=%d: got (%+v,%t), want (%+v,%t)", name, kind, arity, got, gotOK, want, wantOK)
				}
			}

			want, wantOK := legacyVerifierCommandContractAnyRuntime(name, arity)
			got, gotOK := VerifierCommandContractAnyRuntime(name, arity)
			if gotOK != wantOK || !reflect.DeepEqual(got, want) {
				t.Fatalf("any-runtime command reducer differs for %s arity=%d: got (%+v,%t), want (%+v,%t)", name, arity, got, gotOK, want, wantOK)
			}

			for _, profile := range profiles {
				for _, kind := range []VerifierContractKind{VerifierMethodKind, VerifierCommandKind} {
					want, wantOK := legacyJoinVerifierContracts(ApplicableVerifierContracts(name, kind, profile, arity, nil))
					got, gotOK := VerifierContractForCall(name, kind, profile, arity)
					if gotOK != wantOK || !reflect.DeepEqual(got, want) {
						t.Fatalf("call reducer differs for %s kind=%d profile=%d arity=%d: got (%+v,%t), want (%+v,%t)", name, kind, profile, arity, got, gotOK, want, wantOK)
					}
				}

				want, wantOK := legacyVerifierCommandContract(name, profile, arity)
				got, gotOK := VerifierCommandContract(name, profile, arity)
				if gotOK != wantOK || !reflect.DeepEqual(got, want) {
					t.Fatalf("command reducer differs for %s profile=%d arity=%d: got (%+v,%t), want (%+v,%t)", name, profile, arity, got, gotOK, want, wantOK)
				}
			}
		}
	}
}

func maxContractArity(variants []VerifierContractVariant) int {
	limit := 0
	for _, variant := range variants {
		contract := variant.Contract
		limit = max(limit, contract.MinArity+1, len(variant.Arguments)+1)
		if contract.MaxArity >= 0 {
			limit = max(limit, contract.MaxArity+1)
		}
	}
	return limit
}

func legacyVerifierContractForAnyRuntime(name string, kind VerifierContractKind, arity int) (Contract, bool) {
	variants := LookupVerifierContracts(name, kind)
	applicable := make([]VerifierContractVariant, 0, len(variants))
	for _, variant := range variants {
		if arity < variant.Contract.MinArity || variant.Contract.MaxArity >= 0 && arity > variant.Contract.MaxArity ||
			!ContractArgumentsMatch(variant.Arguments, variant.Contract.MaxArity, arity, nil) {
			continue
		}
		variant.Contract = variant.Contract.ForArity(arity)
		applicable = append(applicable, variant)
	}
	return legacyJoinVerifierContracts(applicable)
}

func legacyVerifierCommandContract(name string, profile EngineProfile, arity int) (Contract, bool) {
	contract, ok := legacyJoinVerifierContracts(ApplicableVerifierContracts(name, VerifierCommandKind, profile, arity, nil))
	if ok || len(LookupVerifierContracts(name, VerifierCommandKind)) != 0 {
		return contract, ok
	}
	return legacyJoinVerifierContracts(ApplicableVerifierContracts(name, VerifierMethodKind, profile, arity, nil))
}

func legacyVerifierCommandContractAnyRuntime(name string, arity int) (Contract, bool) {
	contract, ok := legacyVerifierContractForAnyRuntime(name, VerifierCommandKind, arity)
	if ok || len(LookupVerifierContracts(name, VerifierCommandKind)) != 0 {
		return contract, ok
	}
	return legacyVerifierContractForAnyRuntime(name, VerifierMethodKind, arity)
}

func legacyJoinVerifierContracts(variants []VerifierContractVariant) (Contract, bool) {
	if len(variants) == 0 {
		return Contract{}, false
	}
	joined := variants[0].Contract
	for _, variant := range variants[1:] {
		if joined.Effect != variant.Contract.Effect || joined.ResourceFamily != variant.Contract.ResourceFamily ||
			joined.Transfer != variant.Contract.Transfer || joined.ArgumentPolicy != variant.Contract.ArgumentPolicy ||
			joined.Disposition != variant.Contract.Disposition || joined.StateResults != variant.Contract.StateResults ||
			joined.NamedVariable != variant.Contract.NamedVariable ||
			!slices.Equal(joined.MutationTargets, variant.Contract.MutationTargets) ||
			joined.ResultMinArity != variant.Contract.ResultMinArity || joined.ResultMaxArity != variant.Contract.ResultMaxArity {
			return Contract{}, false
		}
		joined.MinArity = max(joined.MinArity, variant.Contract.MinArity)
		if variant.Contract.MaxArity >= 0 && (joined.MaxArity < 0 || variant.Contract.MaxArity < joined.MaxArity) {
			joined.MaxArity = variant.Contract.MaxArity
		}
		if joined.MaxArity >= 0 && joined.MinArity > joined.MaxArity {
			return Contract{}, false
		}
		if joined.Result != variant.Contract.Result {
			joined.Result = ResultUnknown
			joined.Minimum, joined.Maximum = 0, 0
			continue
		}
		if joined.Result == ResultBounded {
			if variant.Contract.Minimum < joined.Minimum {
				joined.Minimum = variant.Contract.Minimum
			}
			if variant.Contract.Maximum > joined.Maximum {
				joined.Maximum = variant.Contract.Maximum
			}
		} else if joined.Result == ResultExact &&
			(joined.Minimum != variant.Contract.Minimum || joined.Maximum != variant.Contract.Maximum) {
			joined.Result = ResultUnknown
			joined.Minimum, joined.Maximum = 0, 0
		}
	}
	return joined, true
}

var benchmarkVerifierContract Contract
var benchmarkVerifierContractOK bool

func BenchmarkVerifierContractAnyRuntime(b *testing.B) {
	for _, test := range []struct {
		name string
		call func() (Contract, bool)
	}{
		{
			name: "slice-join",
			call: func() (Contract, bool) { return legacyVerifierContractForAnyRuntime("REPLACE", VerifierMethodKind, 3) },
		},
		{
			name: "reduce",
			call: func() (Contract, bool) { return VerifierContractForAnyRuntime("REPLACE", VerifierMethodKind, 3) },
		},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				benchmarkVerifierContract, benchmarkVerifierContractOK = test.call()
			}
		})
	}
}
