package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestGlobalFormalCallBindsSourceAndValue(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "CALL USER_F,0", "RETURN", "@USER_F(COUNT)", "RETURN"}, nil)
	function, _, ok := engine.CurrentCallee(authority, "USER_F")
	if !ok {
		t.Fatal("callee missing")
	}
	function.RefParameters = []bool{false}
	function.ParameterDefaults = []string{""}
	function.ParameterOptional = []bool{false}
	function.ClaimEffects, function.ClaimMayReturn, function.RequestCapability = summaryEffectEngine, true, true
	function.ClaimMutations = []mutation.MutationTarget{{Kind: mutation.MutationGlobalElement, Name: "COUNT", Suffix: ":0"}}
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["USER_F"]
	if claim.Capability == nil {
		t.Fatal("callee capability missing")
	}
	revision := claim.Capability.SourceRevision()
	authority = engine.NewCFGAuthority(graph.NewContext(authority.Context().SourceCatalog()), map[string]SummaryCallCapability{
		"USER_F": {Capability: claim.Capability, Revision: revision},
	}, EngineEmueraEM)
	actuals, ok := parseCallSiteActualsWithPolicy(",0", policy)
	if !ok {
		t.Fatal("actuals missing")
	}
	site := CallSiteWitness{Source: "CALL USER_F,0", Command: "CALL", Target: "USER_F", Actuals: actuals, Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy}
	site.BindProfile()
	witness := RuntimeFactCallWitness{Site: site, Fact: "COUNT", Value: Constant(0), Revision: revision,
		PostKind: RuntimeFactCallPostGlobalFormal, Parameter: 0, Capability: claim.Capability}
	if !VerifyRuntimeFactCall(witness) {
		binding, bindingOK := claim.Capability.GlobalFormalBinding(0)
		current, currentRevision, currentOK := engine.CurrentCallee(authority, "USER_F")
		t.Fatalf("valid binding rejected: site=%v binding=%q/%v revision=%v current=%v/%v source=%v", VerifyCallSite(site), binding, bindingOK, claim.Capability.ValidForRevision(revision), currentOK, currentRevision.Matches(revision), claim.Capability.ValidForSource(current))
	}
	stale, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "CALL USER_F,0", "RETURN", "@USER_F(COUNT)", "COUNT=1", "RETURN"}, nil)
	for _, tc := range []struct {
		name   string
		mutate func(*RuntimeFactCallWitness)
	}{
		{"value", func(w *RuntimeFactCallWitness) { w.Value = Constant(1) }},
		{"parameter", func(w *RuntimeFactCallWitness) { w.Parameter = 1 }},
		{"fact", func(w *RuntimeFactCallWitness) { w.Fact = "RESULT" }},
		{"actual", func(w *RuntimeFactCallWitness) { w.Site.Source = "CALL USER_F,1" }},
		{"profile", func(w *RuntimeFactCallWitness) { w.Site.Profile = EngineEmuera1824 }},
		{"callee", func(w *RuntimeFactCallWitness) { w.Site.Target = "OTHER" }},
		{"stale authority", func(w *RuntimeFactCallWitness) { w.Site.Authority = stale }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := witness
			tc.mutate(&altered)
			if VerifyRuntimeFactCall(altered) {
				t.Fatal("altered binding accepted")
			}
		})
	}
}
