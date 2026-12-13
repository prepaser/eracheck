package contracts

import "testing"

func TestDualKindSemanticIsolation(t *testing.T) {
	for _, name := range []string{"ENCODETOUNI", "GETTIME", "OUTPUTLOG", "POWER", "PRINTCPERLINE", "SAVENOS", "VARSIZE"} {
		t.Run(name, func(t *testing.T) {
			if len(LookupVerifierContracts(name, VerifierMethodKind)) == 0 || len(LookupVerifierContracts(name, VerifierCommandKind)) == 0 {
				t.Fatal("missing dual-kind overloads")
			}
			for _, variant := range LookupVerifierContracts(name, VerifierMethodKind) {
				contract := variant.Contract
				effect := "pure-or-read"
				if name == "OUTPUTLOG" {
					effect = "engine"
				}
				policy := "eager"
				if name == "ENCODETOUNI" {
					policy = "eager-prefix"
				}
				if contract.Effect != effect || contract.ArgumentPolicy != policy || len(contract.MutationTargets) != 0 {
					t.Fatalf("method inherited command semantics: %#v", contract)
				}
				if name == "VARSIZE" && variant.Arguments[0].Type != "string" {
					t.Fatal("VARSIZE method must accept a variable name string")
				}
			}
			for _, variant := range LookupVerifierContracts(name, VerifierCommandKind) {
				contract := variant.Contract
				if contract.Result != ResultVoid || contract.Effect != "engine" || contract.ArgumentPolicy != "eager" {
					t.Fatalf("command semantics: %#v", contract)
				}
				writes := (name == "POWER" || name == "PRINTCPERLINE" || name == "SAVENOS") && contract.MaxArity > 0
				if writes != (len(contract.MutationTargets) == 1 && contract.MutationTargets[0] == 0) {
					t.Fatalf("command mutation target: %#v", contract)
				}
			}
		})
	}
}

func TestKindVerifierContractsSeparateSAVENOS(t *testing.T) {
	method, ok := LookupVerifierContract("SAVENOS", VerifierMethodKind)
	if !ok || method.MinArity != 0 || method.MaxArity != 0 || method.Result != ResultBounded || method.Minimum != 20 || method.Maximum != 80 {
		t.Fatalf("method SAVENOS contract = %#v, found=%v", method, ok)
	}
	commands := LookupVerifierContracts("SAVENOS", VerifierCommandKind)
	if len(commands) != 2 {
		t.Fatalf("command SAVENOS overloads = %#v", commands)
	}
	if commands[0].Contract.MinArity != 0 || commands[0].Contract.MaxArity != 0 || commands[0].Contract.Result != ResultVoid ||
		commands[1].Contract.MinArity != 1 || commands[1].Contract.MaxArity != 1 || commands[1].Contract.Result != ResultVoid {
		t.Fatalf("command SAVENOS contracts = %#v", commands)
	}
}
