package contracts

import "testing"

func TestVerifierOverloadJoinPreservesAllPossibleResults(t *testing.T) {
	for _, test := range []struct {
		left, right Contract
		kind        ResultKind
		low, high   int
	}{
		{Contract{Result: ResultExact, Minimum: 1, Maximum: 1}, Contract{Result: ResultExact, Minimum: 1, Maximum: 1}, ResultExact, 1, 1},
		{Contract{Result: ResultExact, Minimum: 1, Maximum: 1}, Contract{Result: ResultExact, Minimum: 2, Maximum: 2}, ResultUnknown, 0, 0},
		{Contract{Result: ResultExact, Minimum: 1, Maximum: 1}, Contract{Result: ResultBounded, Minimum: 0, Maximum: 2}, ResultUnknown, 0, 0},
		{Contract{Result: ResultBounded, Minimum: 1, Maximum: 2}, Contract{Result: ResultBounded, Minimum: -2, Maximum: 4}, ResultBounded, -2, 4},
		{Contract{Result: ResultBounded, Minimum: -2, Maximum: 4}, Contract{Result: ResultBounded, Minimum: 1, Maximum: 2}, ResultBounded, -2, 4},
	} {
		got, ok := JoinVerifierContracts([]VerifierContractVariant{{Contract: test.left}, {Contract: test.right}})
		if !ok || got.Result != test.kind || got.Minimum != test.low || got.Maximum != test.high {
			t.Fatalf("join(%+v, %+v) = %+v, %v", test.left, test.right, got, ok)
		}
	}
}

func TestVerifierOverloadJoinRejectsConflictingEffects(t *testing.T) {
	for _, changed := range []Contract{
		{Effect: "engine"}, {Transfer: "resource-create"}, {ResourceFamily: "map"},
		{ArgumentPolicy: "raw"}, {Disposition: "conflict"}, {NamedVariable: "write"},
		{MutationTargets: []int{0}}, {ResultMinArity: 1}, {ResultMaxArity: 1},
		{MinArity: 1}, {StateResults: StateResults{Absent: StateResult{Kind: StateResultInteger}}},
	} {
		if _, ok := JoinVerifierContracts([]VerifierContractVariant{{}, {Contract: changed}}); ok {
			t.Fatalf("conflicting overload admitted: %+v", changed)
		}
	}
	if _, ok := JoinVerifierContracts(nil); ok {
		t.Fatal("empty overload set admitted")
	}
}

func TestVerifierOverloadJoinIntersectsAcceptedArities(t *testing.T) {
	variants := []VerifierContractVariant{
		{Contract: Contract{MinArity: 1, MaxArity: -1}},
		{Contract: Contract{MinArity: 2, MaxArity: 4}},
	}
	contract, ok := JoinVerifierContracts(variants)
	if !ok || contract.MinArity != 2 || contract.MaxArity != 4 {
		t.Fatalf("runtime arity intersection = %+v, %v", contract, ok)
	}
	variants[0].Contract.MaxArity = 1
	if _, ok := JoinVerifierContracts(variants); ok {
		t.Fatal("disjoint runtime arities were joined")
	}
}

func TestVerifierMetadataJoinsOnlyCompatibleOverloads(t *testing.T) {
	variants := []VerifierContractVariant{
		{Contract: Contract{MinArity: 1, MaxArity: 2, Result: ResultVoid}},
		{Contract: Contract{MinArity: 0, MaxArity: 4, Result: ResultVoid}},
	}
	got, ok := JoinVerifierContractMetadata(variants)
	if !ok || got.MinArity != 0 || got.MaxArity != 4 {
		t.Fatalf("metadata arity union = %+v, %v", got, ok)
	}
	variants[1].Contract.MaxArity = -1
	if got, ok := JoinVerifierContractMetadata(variants); !ok || got.MaxArity != -1 {
		t.Fatal("variadic metadata union lost")
	}
	variants[1].Contract.Effect = "engine"
	if _, ok := JoinVerifierContractMetadata(variants); ok {
		t.Fatal("metadata erased an effect disagreement")
	}
	if _, ok := JoinVerifierContractMetadata(nil); ok {
		t.Fatal("empty metadata accepted")
	}
}

func TestVerifierArgumentPolicyChecksVariadicPrefix(t *testing.T) {
	args := []ContractArgument{{Type: "string"}, {Type: "integer", Optional: true}}
	for _, test := range []struct {
		max, arity int
		types      []string
		valid      bool
	}{
		{2, 0, nil, false}, {2, 1, []string{"string"}, true},
		{2, 2, []string{"string", "integer|variable"}, true},
		{2, 2, []string{"string", "unknown|variable"}, false},
		{2, 2, []string{"string", "string"}, false},
		{-1, 3, []string{"string", "integer", "integer"}, true},
		{-1, 3, []string{"integer", "integer", "integer"}, false},
		{3, 3, []string{"string", "integer", "integer"}, false},
	} {
		if got := ContractArgumentsMatch(args, test.max, test.arity, test.types); got != test.valid {
			t.Fatalf("argument match %+v = %v", test, got)
		}
	}
}

func TestVerifierExplicitRuntimeAvailability(t *testing.T) {
	for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
		for _, em := range []bool{false, true} {
			for _, old := range []bool{false, true} {
				availability := ContractAvailability{EmueraEM: em, Emuera1824: old, KnownEmueraEM: true, Known1824: true}
				want := em || old
				if profile == EngineEmueraEM {
					want = em
				} else if profile == EngineEmuera1824 {
					want = old
				}
				if got := VariantAvailable(availability, profile); got != want {
					t.Fatalf("availability %+v for %v = %v", availability, profile, got)
				}
			}
		}
	}
}
