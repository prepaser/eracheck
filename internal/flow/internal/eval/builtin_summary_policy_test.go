package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func TestBuiltinSummaryPolicyContractDrift(t *testing.T) {
	for _, spec := range contracts.BuiltinSpecs() {
		policy := spec.SummaryPolicy()
		if !policy.Known {
			if PureAbstractBuiltin(spec.Name) {
				t.Fatalf("unaudited method admitted: %s", spec.Name)
			}
			continue
		}
		variants := proofcontracts.LookupVerifierContracts(spec.Name, proofcontracts.VerifierMethodKind)
		if len(variants) == 0 {
			t.Fatalf("audited method lacks independent contract: %s", spec.Name)
		}
		for _, variant := range variants {
			contract := variant.Contract
			if contract.Disposition != "modeled" || policy.ArgumentsOnly() && contract.Effect != "pure-or-read" {
				t.Fatalf("summary eligibility exceeds verifier contract: %s %+v", spec.Name, contract)
			}
		}
		if PureAbstractBuiltin(spec.Name) != policy.ArgumentsOnly() {
			t.Fatalf("flow bypasses summary policy: %s", spec.Name)
		}
	}
}

func TestBuiltinSummaryPolicyStateBoundaries(t *testing.T) {
	for _, name := range []string{"ABS", "INRANGE", "TOSTR", "HTML_ESCAPE"} {
		if !PureAbstractBuiltin(name) {
			t.Fatalf("argument-only method rejected: %s", name)
		}
	}
	for _, name := range []string{"RAND", "GETDISPLAYLINE", "GETMETH", "GETMETHS", "STRFORM", "HTML_STRINGLEN", "HTML_STRINGLINES", "HTML_SUBSTRING", "MISSING"} {
		if PureAbstractBuiltin(name) {
			t.Fatalf("state/source-dependent method admitted: %s", name)
		}
	}
	rand, _ := contracts.Builtin("RAND")
	if p := rand.SummaryPolicy(); !p.Nondeterministic || p.Reads&contracts.EffectEngine == 0 || p.Writes&contracts.EffectEngine == 0 {
		t.Fatal("RAND lost random-state dependency")
	}
	form, _ := contracts.Builtin("STRFORM")
	if p := form.SummaryPolicy(); !p.EvaluatesSource || p.Writes != contracts.EffectAll {
		t.Fatal("STRFORM lost dynamic evaluation boundary")
	}
	for _, support := range []contracts.BuiltinSupport{contracts.BuiltinConservative, contracts.BuiltinConflict} {
		spec, _ := contracts.Builtin("ABS")
		spec.MethodSupport = support
		if spec.SummaryPolicy().Known {
			t.Fatal("unsupported contract gained summary semantics")
		}
	}
}
