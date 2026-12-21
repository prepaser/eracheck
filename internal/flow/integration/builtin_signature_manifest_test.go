package integration

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestRuntimeSpecificMethodArityDiagnostics(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_ARRAY, 2\n#DIM USER_N\nUSER_N = ARRAYMSORT(USER_ARRAY)\nUSER_N = GETNUM(ABL, \"x\", 0)\nPRINTS REPLACE(\"a\", \"a\", \"b\", 0)\nUSER_N = GSETPEN(0, 0)\n"), 0o644)
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result, "ERA178")
		var lines []int
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA178" {
				lines = append(lines, diagnostic.Line)
			}
		}
		var want []int
		if engine == "emuera-em" {
			want = []int{7}
		}
		if engine == "emuera-1824" {
			want = []int{4, 5, 6}
		}
		if !slices.Equal(lines, want) {
			t.Errorf("%s arity lines=%v, want %v: %+v", engine, lines, want, result.Diagnostics)
		}
	}
}

func TestGCLEARSixArgumentOverloadFollowsRuntime(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\nUSER_N = GCLEAR(0, 0, 0, 0, 1, 1)\n"), 0o644)
	for _, test := range []struct {
		engine string
		want   int
	}{
		{engine: "common", want: 0},
		{engine: "emuera-em", want: 0},
		{engine: "emuera-1824", want: 1},
	} {
		t.Run(test.engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA178")
			got := 0
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" {
					got++
				}
			}
			if got != test.want {
				t.Fatalf("%s GCLEAR arity diagnostics=%d, want %d: %+v", test.engine, got, test.want, result.Diagnostics)
			}
			if hasDiagnostic(result, "ERA178", 3) != (test.want == 1) {
				t.Fatalf("%s GCLEAR diagnostic location: %+v", test.engine, result.Diagnostics)
			}
		})
	}
}

func TestMethodSignatureManifestMatchesRegistry(t *testing.T) {
	for spec := range contracts.BuiltinViews {
		name := spec.Name
		if spec.Contract == nil {
			continue
		}
		for _, engine := range []struct {
			name      string
			profile   pkvalue.EngineProfile
			available bool
		}{
			{"emuera-em", pkvalue.EngineEmueraEM, spec.EmueraEM},
			{"emuera-1824", pkvalue.EngineEmuera1824, spec.Emuera1824},
		} {
			if !engine.available {
				continue
			}
			contract := spec.MethodContractForEngine(engine.name)
			if contract == nil {
				t.Errorf("%s %s: registry has no method contract", name, engine.name)
				continue
			}
			limit := max(contract.Min, contract.Max, len(contract.Strings)) + 2
			for arity := 0; arity <= limit; arity++ {
				variants := proofcontracts.ApplicableVerifierContracts(name, proofcontracts.VerifierMethodKind, engine.profile, arity, nil)
				want := arity >= contract.Min && (contract.Max < 0 || arity <= contract.Max)
				if (len(variants) != 0) != want {
					t.Errorf("%s %s arity %d: registry=%t manifest=%t", name, engine.name, arity, want, len(variants) != 0)
				}
				for _, variant := range variants {
					for index, argument := range variant.Arguments {
						if index >= arity || index >= len(contract.Strings) {
							continue
						}
						if argument.Type == "string" && !contract.Strings[index] || argument.Type == "integer" && contract.Strings[index] {
							t.Errorf("%s %s argument %d: registry string=%t manifest=%s", name, engine.name, index, contract.Strings[index], argument.Type)
						}
					}
				}
			}
		}
	}
}

func TestCountedMethodOverloadsMatchVerifier(t *testing.T) {
	for spec := range contracts.BuiltinViews {
		name := spec.Name
		if len(spec.CountContracts)+len(spec.EmueraEMCountContracts)+len(spec.Emuera1824CountContracts) == 0 {
			continue
		}
		for _, engine := range []struct {
			profile   pkvalue.EngineProfile
			available bool
		}{{pkvalue.EngineEmueraEM, spec.EmueraEM}, {pkvalue.EngineEmuera1824, spec.Emuera1824}} {
			if !engine.available {
				continue
			}
			counts := spec.CountContractsForEngine(map[pkvalue.EngineProfile]string{
				pkvalue.EngineEmueraEM:   "emuera-em",
				pkvalue.EngineEmuera1824: "emuera-1824",
			}[engine.profile])
			for count := range counts {
				if len(proofcontracts.ApplicableVerifierContracts(name, proofcontracts.VerifierMethodKind, engine.profile, count, nil)) == 0 {
					t.Errorf("%s profile %d: missing counted arity %d", name, engine.profile, count)
				}
			}
			for _, variant := range proofcontracts.LookupVerifierContracts(name, proofcontracts.VerifierMethodKind) {
				if variant.Contract.MaxArity < 0 {
					continue
				}
				for count := variant.Contract.MinArity; count <= variant.Contract.MaxArity; count++ {
					if len(proofcontracts.ApplicableVerifierContracts(name, proofcontracts.VerifierMethodKind, engine.profile, count, nil)) == 0 {
						continue
					}
					if _, exists := counts[count]; !exists {
						t.Errorf("%s: unexpected verifier arity %d", name, count)
					}
				}
			}
		}
	}
}
