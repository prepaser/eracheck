package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestFormattedBuiltinOutputPreservation(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "USER_S", Source: "#DIMS USER_S,2"}, {Name: "USER_REF", Source: "#DIMS REF USER_REF,0"}, {Name: "USER_N", Source: "#DIM USER_N,2"}}
	for _, tc := range []struct {
		source, fact string
		preserved    bool
	}{
		{`PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}`, "$ARRAY:USER_S:0", false},
		{`PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}`, "$ARRAY:USER_S:1", true},
		{`PRINTFORM {XML_GET("<root/>","/missing",USER_S:1,4)}`, "$ARRAY:USER_S:0", true},
		{`PRINTFORM {XML_GET("<root/>","/root",1,4)}`, "$ARRAY:USER_REF:0", false},
		{`PRINTFORM {XML_GET("<root/>","/root",1,4)}`, "$ARRAY:USER_REF:1", true},
		{`PRINTFORM %DT_TOXML("d",USER_S:1)%`, "$ARRAY:USER_S:0", false},
		{`PRINTFORM %DT_TOXML("d",USER_S:1)%`, "$ARRAY:USER_S:1", true},
		{`PRINTFORM %MAP_GETKEYS("m",USER_S,1)%`, "$ARRAY:USER_S:0", false},
		{`PRINTFORM %MAP_GETKEYS("m",USER_S,0)%`, "$ARRAY:USER_S:0", true},
		{`PRINTFORM {CHKDATA(0)}`, "$ARRAY:USER_REF:0", false},
		{`PRINTFORM {CHKDATA(0)}`, "$ARRAY:USER_REF:1", true},
		{`PRINTFORM {CHKDATA(0)}`, "$ARRAY:USER_N:0", true},
		{`PRINTFORM \@0?{XML_GET("<root/>","/root",USER_S:1,4)}#skip\@`, "$ARRAY:USER_S:0", true},
		{`PRINTFORM \@1?{XML_GET("<root/>","/root",USER_S:1,4)}#skip\@`, "$ARRAY:USER_S:0", false},
		{`PRINTV 0 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}")`, "$ARRAY:USER_S:0", true},
		{`PRINTV 1 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}")`, "$ARRAY:USER_S:0", false},
		{`PRINTV 0 && STRLENS(@"{XML_GET()}")`, "$ARRAY:USER_S:0", false},
	} {
		t.Run(tc.source+"/"+tc.fact, func(t *testing.T) {
			w := RuntimeStatementPreservationWitness{Source: tc.source, Fact: tc.fact, Profile: EngineEmueraEM, profileBound: true, Declarations: declarations}
			if result := VerifyRuntimeStatementPreservation(w); result.Certified != tc.preserved {
				t.Fatalf("preservation = %+v, want %v", result, tc.preserved)
			}
		})
	}
}

func TestFormattedBuiltinOutputPreservationWithCFG(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct{ source, fact, declaration string }{
		{`PRINTFORM {XML_GET("<root/>","/root",USER_S:1,4)}`, "$ARRAY:USER_S:0", "#DIMS USER_S,2"},
		{`PRINTFORM {CHKDATA(0)}`, "$ARRAY:USER_REF:0", "#DIMS REF USER_REF,0"},
	} {
		lines := []string{"@MAIN", "CALL WORK,RESULTS", "RETURN", "@WORK(USER_REF)", "#DIMS REF USER_REF,0", "#DIMS USER_S,2", tc.source, "RETURN"}
		authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
		function, ok := engine.CurrentSourceFunction(authority, "WORK")
		if !ok {
			t.Fatal("missing WORK")
		}
		found := false
		for index, node := range function.CFG.Nodes {
			if node.Source != tc.source {
				continue
			}
			found = true
			name := runtimeOutputFactBase(tc.fact)
			w := RuntimeStatementPreservationWitness{Source: tc.source, SourceNode: index, FunctionOwner: "WORK", Fact: tc.fact, NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: name, Source: tc.declaration}}}
			if result := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); result.Certified {
				t.Errorf("%s preserved changed fact: %+v", tc.source, result)
			}
		}
		if !found {
			t.Fatalf("missing source node %q", tc.source)
		}
	}
}
