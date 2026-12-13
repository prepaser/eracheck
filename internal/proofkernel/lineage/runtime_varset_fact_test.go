package lineage

import "testing"

func TestRuntimeVarSetFact(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	base := RuntimeFactWitness{
		Kind: RuntimeFactVarSet, Source: "VARSET USER_A,0,4294967296,4294967297", Fact: "$ARRAY:USER_A:0", Value: Constant(0),
		Declarations: []MutationDeclaration{{Name: "USER_A", Source: "#DIM USER_A,2"}}, NamePolicy: policy,
	}
	if !VerifyRuntimeFact(base) {
		t.Fatal("wrapped range should establish element 0")
	}
	for _, test := range []struct {
		name   string
		change func(*RuntimeFactWitness)
	}{
		{"wrong value", func(w *RuntimeFactWitness) { w.Value = Constant(1) }},
		{"empty range", func(w *RuntimeFactWitness) { w.Source = "VARSET USER_A,0,2,2" }},
		{"different index", func(w *RuntimeFactWitness) { w.Fact = "$ARRAY:USER_A:1" }},
		{"out of bounds", func(w *RuntimeFactWitness) { w.Source = "VARSET USER_A,0,-1,1" }},
		{"reference declaration", func(w *RuntimeFactWitness) {
			w.Declarations = []MutationDeclaration{{Name: "USER_A", Source: "#DIM REF USER_A,2"}}
		}},
		{"foreign target", func(w *RuntimeFactWitness) { w.Source = "VARSET USER_B,0,0,1" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := base
			test.change(&w)
			if VerifyRuntimeFact(w) {
				t.Fatal("invalid origin accepted")
			}
		})
	}
	system := RuntimeFactWitness{Kind: RuntimeFactVarSet, Source: "VARSET V,0,0,3", Fact: "V", Value: Constant(0), NamePolicy: policy}
	if !VerifyRuntimeFact(system) {
		t.Fatal("system array element zero should be established")
	}
	for _, tc := range []struct{ source, fact string }{
		{"VARSET V,0,1,3", "V"},
		{"VARSET V,0,0", "V"},
		{"VARSET CSTR,0,0,3", "CSTR"},
		{"VARSET USER_UNKNOWN,0,0,3", "USER_UNKNOWN"},
	} {
		w := system
		w.Source, w.Fact = tc.source, tc.fact
		if VerifyRuntimeFact(w) {
			t.Errorf("invalid system array origin accepted: %s", tc.source)
		}
	}

}

func TestRuntimeVarSetWholeArrayOrigins(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		source, fact, declaration string
		want                      bool
	}{
		{"VARSET USER_A,0", "$ARRAY:USER_A:0", "#DIM USER_A,2", true},
		{"VARSET USER_A", "$ARRAY:USER_A:0", "#DIM USER_A,2", true},
		{"VARSET USER_A,0", "$ARRAY:USER_A:0:0", "#DIM USER_A,2,2", true},
		{"VARSET USER_A:0:0,0,1,1", "$ARRAY:USER_A:0:0", "#DIM USER_A,2,2", true},
		{"VARSET USER_A,0,1,1", "$ARRAY:USER_A:0:0", "#DIM USER_A,2,2", false},
		{"VARSET USER_A:0:0,0,USER_X,1", "$ARRAY:USER_A:0:0", "#DIM USER_A,2,2", false},
		{"VARSET USER_A:0:1,0,1,1", "$ARRAY:USER_A:2:0", "#DIM USER_A,2,2", false},
		{"VARSET USER_A:0:0,0", "$ARRAY:USER_A:0:0", "#DIM REF USER_A,2,2", false},
	} {
		w := RuntimeFactWitness{Kind: RuntimeFactVarSet, Source: tc.source, Fact: tc.fact, Value: Constant(0), Declarations: []MutationDeclaration{{Name: "USER_A", Source: tc.declaration}}, NamePolicy: policy}
		if got := VerifyRuntimeFact(w); got != tc.want {
			t.Errorf("%s %s: got %v, want %v", tc.source, tc.fact, got, tc.want)
		}
	}
}
