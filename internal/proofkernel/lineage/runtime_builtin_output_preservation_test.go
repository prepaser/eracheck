package lineage

import "testing"

func TestRuntimeBuiltinOutputPreservation(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "USER_S", Source: "#DIMS USER_S,2"}, {Name: "USER_N", Source: "#DIM USER_N,2"}, {Name: "USER_R", Source: "#DIMS USER_R"}}
	for _, tc := range []struct {
		source, fact string
		preserved    bool
	}{
		{`DT_TOXML "d",USER_S:1`, "$ARRAY:USER_S:0", false},
		{`USER_R '= DT_TOXML("d",USER_S:1)`, "$ARRAY:USER_S:0", false},
		{`USER_R '= DT_TOXML("d",USER_S:1)`, "$ARRAY:USER_S:1", true},
		{`USER_N=XML_GET("<root/>","/root",USER_S:1,4)`, "$ARRAY:USER_S:0", false},
		{`USER_N=XML_GET("<root/>","/root",USER_S:1,4)`, "$ARRAY:USER_S:1", true},
		{`USER_N=XML_GET("<root/>","/missing",USER_S:1,4)`, "$ARRAY:USER_S:0", true},
		{`DT_TOXML "d",USER_S:1`, "$ARRAY:USER_S:1", true},
		{`XML_GET "<root/>","/root",USER_S:1,4`, "$ARRAY:USER_S:0", false},
		{`XML_GET "<root/>","/root",USER_S:1,4`, "$ARRAY:USER_S:1", true},
		{`XML_GET "<root/>","/missing",USER_S:1,4`, "$ARRAY:USER_S:0", true},
		{`XML_GET "<root/>","/root",1,4`, "RESULTS", false},
		{`DT_COLUMN_NAMES "d",USER_S:1`, "$ARRAY:USER_S:0", false},
		{`ENUMFUNCBEGINSWITH "USER_",USER_S:1`, "$ARRAY:USER_S:0", false},
		{`ENUMFUNCBEGINSWITH "",USER_S:1`, "$ARRAY:USER_S:0", true},
		{`REGEXPMATCH "x","x",1`, "$ARRAY:RESULT:1", false},
		{`IF @"{REGEXPMATCH("x","x",1)}"=="x"`, "$ARRAY:RESULT:1", false},
		{`IF @"{REGEXPMATCH("x","x",0)}"=="x"`, "$ARRAY:RESULT:1", true},
		{`IF @"{REGEXPMATCH("x","x",1)}"=="x"`, "$ARRAY:RESULT:0", true},
		{`IF @"{REGEXPMATCH("x","x",1)}"=="x"`, "$ARRAY:RESULTS:0", false},
		{`REGEXPMATCH "x","x",USER_N,USER_S:1`, "$ARRAY:USER_S:0", false},
		{`ENUMFILES "folder","*",0,USER_S:1`, "$ARRAY:USER_S:0", false},
	} {
		t.Run(tc.source+"/"+tc.fact, func(t *testing.T) {
			got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: tc.source, Fact: tc.fact, Profile: EngineEmueraEM, profileBound: true, Declarations: declarations})
			if got.Certified != tc.preserved {
				t.Fatalf("preserved = %v, want %v: %+v", got.Certified, tc.preserved, got)
			}
		})
	}
}
