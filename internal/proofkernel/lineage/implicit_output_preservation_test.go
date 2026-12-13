package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestImplicitOutputPreservation(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "USER_REF", Source: "#DIMS REF USER_REF,0"}, {Name: "USER_N", Source: "#DIM USER_N,2"}, {Name: "USER_NR", Source: "#DIM REF USER_NR,0"}}
	for _, tc := range []struct {
		source, fact string
		preserved    bool
	}{
		{`IF CHKDATA(0)`, "$ARRAY:USER_REF:0", false},
		{`IF CHKDATA(0)`, "$ARRAY:USER_REF:1", true},
		{`IF CHKDATA(0)`, "$ARRAY:USER_N:0", true},
		{`IF CHKDATA(0)`, "$ARRAY:RESULT:0", true},
		{`CHKDATA 0`, "$ARRAY:RESULT:0", false},
		{`CHKDATA 0`, "$ARRAY:RESULT:1", true},
		{`ABS -1`, "$ARRAY:USER_NR:0", false},
		{`ABS -1`, "$ARRAY:USER_NR:1", true},
		{`ABS -1`, "$ARRAY:USER_REF:0", true},
		{`IF ABS(-1)`, "$ARRAY:USER_NR:0", true},
		{`PRINTL text`, "$ARRAY:USER_NR:0", true},
		{`POWER USER_N:1,2,3`, "$ARRAY:USER_NR:0", true},
		{`DT_TOXML "d"`, "$ARRAY:USER_REF:0", false},
		{`ENUMFUNCBEGINSWITH ""`, "$ARRAY:USER_NR:0", false},
		{`ENUMFUNCBEGINSWITH ""`, "$ARRAY:USER_REF:0", true},
		{`IF CHKCHARADATA("x")`, "$ARRAY:USER_REF:0", false},
		{`IF FIND_CHARADATA("*")`, "$ARRAY:USER_REF:1", false},
		{`IF HTML_SUBSTRING("ABC",1)=="A"`, "$ARRAY:USER_REF:1", false},
		{`IF HTML_SUBSTRING("ABC",1)=="A"`, "$ARRAY:USER_REF:2", true},
		{`IF 1`, "$ARRAY:USER_REF:0", true},
	} {
		t.Run(tc.source+"/"+tc.fact, func(t *testing.T) {
			w := RuntimeStatementPreservationWitness{Source: tc.source, Fact: tc.fact, Profile: EngineEmueraEM, profileBound: true, Declarations: declarations}
			if got := VerifyRuntimeStatementPreservation(w); got.Certified != tc.preserved {
				t.Fatalf("preservation = %+v, want %v", got, tc.preserved)
			}
		})
	}
}

func TestImplicitOutputPreservationWithCFG(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, statement := range []string{`IF CHKDATA(0)`, `IF CHKCHARADATA("x")`, `IF FIND_CHARADATA("*")`, `IF HTML_SUBSTRING("ABC",1)=="A"`} {
		lines := []string{"@MAIN", "CALL WORK,RESULTS,RESULT", "RETURN", "@WORK(USER_REF,USER_N)", "#DIMS REF USER_REF,0", "#DIM REF USER_N,0", statement, "PRINTL x", "ENDIF", "RETURN"}
		sourceLines := make([]source.Line, len(lines))
		for i, text := range lines {
			sourceLines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
		}
		catalog := source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{sourceLines}}, policy)
		context := graph.NewContext(catalog)
		defer context.Release()
		authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
		function, ok := engine.CurrentSourceFunction(authority, "WORK")
		if !ok {
			t.Fatal("missing WORK")
		}
		for index, node := range function.CFG.Nodes {
			if node.Source != statement {
				continue
			}
			w := RuntimeStatementPreservationWitness{Source: statement, SourceNode: index, FunctionOwner: "WORK", Fact: "$ARRAY:USER_REF:0", NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: "USER_REF", Source: "#DIMS REF USER_REF,0"}}}
			if got := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); got.Certified {
				t.Errorf("%s preserved REF: %+v", statement, got)
			}
			w.Declarations[0].Source = "#DIM REF USER_REF,0"
			if got := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); got.Certified {
				t.Errorf("%s accepted forged REF type: %+v", statement, got)
			}
			w.Fact = "$ARRAY:USER_N:0"
			if got := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); !got.Certified {
				t.Errorf("%s lost numeric REF: %+v", statement, got)
			}

		}
	}
}

func TestImplicitOutputDoesNotTrustShadowedSystemType(t *testing.T) {
	w := RuntimeStatementPreservationWitness{Source: `IF CHKDATA(0)`, Fact: "$ARRAY:RESULT:0", Profile: EngineEmueraEM, profileBound: true, Declarations: []MutationDeclaration{{Name: "RESULT", Source: "#DIMS REF RESULT,0"}}}
	if got := VerifyRuntimeStatementPreservation(w); got.Certified {
		t.Fatalf("accepted a possibly shadowed system variable: %+v", got)
	}
}
