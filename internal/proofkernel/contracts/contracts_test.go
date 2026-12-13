package contracts

import "testing"

func TestGeneratedVerifierContracts(t *testing.T) {
	if len(VerifierContracts) == 0 {
		t.Fatal("generated verifier contracts are empty")
	}
	for name, contract := range VerifierContracts {
		if name == "" || contract.MaxArity >= 0 && contract.MinArity > contract.MaxArity {
			t.Fatalf("invalid verifier contract %q: %+v", name, contract)
		}
	}
}

func TestGeneratedVerifierContractKinds(t *testing.T) {
	if len(MethodVerifierContractOverloads) == 0 || len(CommandVerifierContractOverloads) == 0 {
		t.Fatal("generated verifier contract overloads are incomplete")
	}
	for name, variants := range MethodVerifierContractOverloads {
		if got := LookupVerifierContracts(name, VerifierMethodKind); len(got) != len(variants) {
			t.Fatalf("method lookup %q returned %d variants, want %d", name, len(got), len(variants))
		}
	}
	for name, variants := range CommandVerifierContractOverloads {
		if got := LookupVerifierContracts(name, VerifierCommandKind); len(got) != len(variants) {
			t.Fatalf("command lookup %q returned %d variants, want %d", name, len(got), len(variants))
		}
	}
}

func TestGeneratedSystemVariables(t *testing.T) {
	if len(systemVariableSpecs) == 0 {
		t.Fatal("generated system variables are empty")
	}
	for name, spec := range systemVariableSpecs {
		if name == "" || spec.Name != name || spec.Rank > 3 {
			t.Fatalf("invalid system variable %q: %+v", name, spec)
		}
	}
}
