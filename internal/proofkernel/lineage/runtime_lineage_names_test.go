package lineage

import "testing"

func TestRuntimeFactLineageRespectsNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	declarations := []MutationDeclaration{{Name: "Xſ", Source: "#DIM Xſ, 2"}, {Name: "XS", Source: "#DIM XS, 2"}}
	for _, test := range []struct {
		source string
		fact   string
		want   bool
	}{
		{"Xſ = 0", "Xſ", false},
		{"XS = 0", "Xſ", true},
		{"Xſ:0 = 0", "$ARRAY:Xſ:0", false},
		{"XS:0 = 0", "$ARRAY:Xſ:0", true},
		{"Xſ:1 = 0", "$ARRAY:Xſ:0", true},
	} {
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: test.source, Fact: test.fact, Declarations: declarations, NamePolicy: policy,
		})
		if got.Certified != test.want {
			t.Errorf("%q preserving %q: %+v, want %v", test.source, test.fact, got, test.want)
		}
	}
	policy.Variables = NameMatchExact
	declarations = []MutationDeclaration{{Name: "v", Source: "#DIM v"}, {Name: "v\u00a0", Source: "#DIM v\u00a0"}}
	for _, source := range []string{"v = 0", "v\u00a0 = 0"} {
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: "v\u00a0", Declarations: declarations, NamePolicy: policy,
		})
		if want := source == "v = 0"; got.Certified != want {
			t.Errorf("%q preserving NBSP name: %+v, want %v", source, got, want)
		}
	}
	if got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "IF GETVAR(\"v\u00a0\") == 2", Fact: "v", Declarations: declarations, NamePolicy: policy,
	}); !got.Certified {
		t.Errorf("NBSP getter changed unrelated fact: %+v", got)
	}
}
