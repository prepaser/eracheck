package lineage

import (
	"sync"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestStaticPrivateCallPostSourceBinding(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	lines := []string{"@USER_F(ARG)", "#DIM USER_G", "IF ARG==0", "USER_G=0", "ELSE", "USER_G=1", "ENDIF", "RETURN"}
	authority, claims := dynamicMethodAuthority(t, policy, lines, nil, "USER_F")
	function, _, ok := engine.CurrentCallee(authority, "USER_F")
	if !ok {
		t.Fatal("callee missing")
	}
	claim := claims["USER_F"]
	revision := claim.Capability.SourceRevision()
	authority = engine.NewCFGAuthority(graph.NewContext(authority.Context().SourceCatalog()), map[string]SummaryCallCapability{"USER_F": {Capability: claim.Capability, Revision: revision}}, EngineEmueraEM)
	actuals, ok := parseCallSiteActualsWithPolicy(",1", policy)
	if !ok {
		t.Fatal("actuals missing")
	}
	site := CallSiteWitness{Source: "CALL USER_F,1", Command: "CALL", Target: "USER_F", FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "USER_F", Actuals: actuals, Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy}
	site.BindProfile()
	witness := RuntimeFactCallWitness{Site: site, Fact: "USER_G", Value: Constant(1), Revision: revision, PostKind: RuntimeFactCallPostStaticPrivate, Capability: claim.Capability}
	if !VerifyRuntimeFactCall(witness) {
		t.Fatal("valid post rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*RuntimeFactCallWitness)
	}{
		{"value", func(w *RuntimeFactCallWitness) { w.Value = Constant(0) }},
		{"fact", func(w *RuntimeFactCallWitness) { w.Fact = "OTHER" }},
		{"actual", func(w *RuntimeFactCallWitness) { w.Site.Source = "CALL USER_F,0" }},
		{"caller", func(w *RuntimeFactCallWitness) {
			w.Site.FunctionIdentity = "file:1:@OTHER"
			w.Site.FunctionOwner = "OTHER"
		}},
		{"profile", func(w *RuntimeFactCallWitness) { w.Site.Profile = EngineEmuera1824 }},
		{"callee", func(w *RuntimeFactCallWitness) { w.Site.Target = "OTHER" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := witness
			tc.mutate(&altered)
			if VerifyRuntimeFactCall(altered) {
				t.Fatal("altered witness accepted")
			}
		})
	}
	if !claim.Preservation.Valid() {
		t.Fatal("preservation token missing")
	}
	preserve := RuntimeFactCallPreserveWitness{Site: site, Fact: "USER_G", Token: claim.Preservation, Revision: claim.Preservation.SourceRevision()}
	if VerifyRuntimeFactCallPreservation(preserve) {
		t.Fatal("static fact preserved across reentry")
	}
}

func TestStaticReentryOrder(t *testing.T) {
	lines := referenceBindingLines(
		"@MAIN", "CALL LEFT", "CALL RIGHT", "RETURN",
		"@LEFT", "CALL LEAF", "RETURN",
		"@RIGHT", "CALL LEAF", "RETURN",
		"@LEAF", "RETURN",
		"@LOOP", "CALL LEFT", "CALL LOOP", "RETURN",
		"@DYNAMIC", "CALL LEFT", "CALLFORM %ARG%", "RETURN",
	)
	authority, names, tokens := referenceBindingAuthority(t, lines, false, true)
	if StaticCallMayReenter(authority, "MAIN", "LOOP", names, tokens) {
		t.Fatal("acyclic subtree rejected")
	}
	var wg sync.WaitGroup
	for _, tc := range []struct {
		target, owner string
		want          bool
	}{
		{"LEFT", "MAIN", false},
		{"LEFT", "leaf", true},
		{"RIGHT", "LEFT", false},
		{"MAIN", "RIGHT", true},
		{"LOOP", "MAIN", true},
		{"DYNAMIC", "MAIN", true},
	} {
		wg.Go(func() {
			if got := StaticCallMayReenter(authority, tc.target, tc.owner, names, tokens); got != tc.want {
				t.Errorf("%s -> %s: got %t, want %t", tc.target, tc.owner, got, tc.want)
			}
		})
	}
	wg.Wait()
	authority.Context().Release()
	if !StaticCallMayReenter(authority, "LEFT", "MAIN", names, tokens) {
		t.Fatal("reused a released snapshot")
	}
}

func TestStaticNumericScalarShape(t *testing.T) {
	for _, tc := range []struct {
		declaration string
		want        bool
	}{
		{"#DIM USER_G", true}, {"#DIM STATIC USER_G", true}, {"#DIMS USER_G", false},
		{"#DIM DYNAMIC USER_G", false}, {"#DIM REF USER_G", false}, {"#DIM USER_G,2,2", false},
		{"#DIM USER_G=1", false}, {"#DIM ARG", false},
	} {
		declarations := []string{tc.declaration}
		if tc.declaration == "#DIM ARG" {
			declarations = append(declarations, "#DIM USER_G")
		}
		if got := staticNumericScalar(declarations, "USER_G", NamePolicy{}, SyntaxPolicy{}); got != tc.want {
			t.Errorf("%s: got %t", tc.declaration, got)
		}
	}
}

func TestStaticCallMayReenterWithReferenceArguments(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct {
		name, inner string
		want        bool
	}{
		{"disjoint", "USER_C:1:2=0", false},
		{"reenters owner", "USER_TMP=MAIN()", true},
		{"unresolved", "USER_TMP=UNKNOWN()", true},
		{"dynamic", "CALLFORM %USER_C%", true},
		{"qualified", "USER_Z@MAIN=1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{
				"@MAIN", "#DIM USER_Z", "RETURN",
				"@USER_F(USER_A)", "#FUNCTION", "#DIM REF USER_A,0,0", "#DIM USER_TMP", "USER_TMP=USER_G(USER_A)", "RETURNF 1/USER_A:1:2",
				"@USER_G(USER_C)", "#FUNCTION", "#DIM REF USER_C,0,0", "#DIM USER_TMP", tc.inner, "RETURNF 1",
			}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			if got := StaticCallMayReenter(authority, "USER_F", "MAIN", policy, SyntaxPolicy{}); got != tc.want {
				t.Fatalf("reentry = %v, want %v", got, tc.want)
			}
		})
	}
}
