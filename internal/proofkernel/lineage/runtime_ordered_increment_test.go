package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestOrderedIncrementRequiresReachedSourceMutation(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		name, source string
		skip         string
		want         bool
	}{
		{"SIF postfix", "SIF USER_N--", "SKIPDISP 0", true},
		{"SIF prefix", "SIF --USER_N", "SKIPDISP 0", true},
		{"SIF wrong direction", "SIF USER_N++", "SKIPDISP 0", false},
		{"SIF short circuit", "SIF 0 && --USER_N", "SKIPDISP 0", false},
		{"lazy selector", "USER_R=(--USER_N) && 0", "SKIPDISP 0", true},
		{"unknown lazy value", "USER_R=((--USER_N)+USER_R) && 0", "SKIPDISP 0", true},
		{"unknown ternary value", "USER_R=((--USER_N)+USER_R) ? 1 # 2", "SKIPDISP 0", true},
		{"unknown ternary both update", "USER_R=USER_R ? --USER_N # --USER_N", "SKIPDISP 0", true},
		{"unknown ternary one update", "USER_R=USER_R ? --USER_N # 0", "SKIPDISP 0", false},
		{"indexed lazy selector", "USER_R=(--USER_N:0) && 0", "SKIPDISP 0", true},
		{"indexed lazy condition", "USER_R=USER_N:0 && (--USER_N)", "SKIPDISP 0", true},
		{"conditional selector", "USER_R=(--USER_N) ? 5 # 2", "SKIPDISP 0", true},
		{"short circuit prevents update", "USER_R=0 && (--USER_N)", "SKIPDISP 0", false},
		{"selector and branch updates", "USER_R=(--USER_N) ? ++USER_N # 0", "SKIPDISP 0", true},
		{"selector and taken branch updates", "USER_R=(USER_N--) ? ++USER_N # 0", "SKIPDISP 0", false},
		{"conditional source", "SIF (--USER_N) || 1", "SKIPDISP 0", true},
		{"print", "PRINTV (--USER_N)+SQRT(USER_N)", "SKIPDISP 0", true},
		{"format", "PRINTFORM {(--USER_N)+SQRT(USER_N)}", "SKIPDISP 0", true},
		{"power", "POWER USER_R,2,--USER_N", "SKIPDISP 0", true},
		{"compound", "USER_R/=2+(--USER_N)", "SKIPDISP 0", true},
		{"batch", "USER_A:USER_I=(--USER_N)+1,2", "SKIPDISP 0", true},
		{"batch target mutation", "USER_A:(++USER_N)=(--USER_N)+1,2", "SKIPDISP 0", false},
		{"datatable needs column proof", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,10`, "SKIPDISP 0", false},
		{"datatable conditional", `DT_COLUMN_OPTIONS "d","id",DEFAULT,0&&(--USER_N)`, "SKIPDISP 0", false},
		{"datatable dynamic name", `DT_COLUMN_OPTIONS USER_R,"id",DEFAULT,--USER_N`, "SKIPDISP 0", false},
		{"datatable unsupported option", `DT_COLUMN_OPTIONS "d","id",OTHER,--USER_N`, "SKIPDISP 0", false},
		{"skipped", "PRINTV (--USER_N)+SQRT(USER_N)", "SKIPDISP 1", false},
		{"short circuit", "PRINTV 0&&(--USER_N)", "SKIPDISP 0", false},
		{"conditional", "PRINTV 1?(--USER_N):0", "SKIPDISP 0", false},
		{"multiple", "PRINTV (--USER_N)+(++USER_N)", "SKIPDISP 0", false},
		{"other mutation", "PRINTV (--USER_N)+(++USER_R)", "SKIPDISP 0", false},
		{"target overwritten", "USER_N=2+(--USER_N)", "SKIPDISP 0", false},
		{"compound target overwritten", "USER_N*=--USER_N", "SKIPDISP 0", true},
		{"compound selector evaluated twice", "USER_A:(--USER_N)*=2", "SKIPDISP 0", false},
		{"unknown call", "PRINTV USER_F(--USER_N)", "SKIPDISP 0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", "#DIM USER_A,4", "#DIM USER_I", tc.skip, "USER_N=1", tc.source, "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			statement := RuntimeStatementPreservationWitness{Source: tc.source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow,
				Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}, {Name: "USER_A", Source: "#DIM USER_A,4"}}}
			w := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: tc.source, Fact: "USER_N", Target: "USER_N", Previous: Constant(1), Value: Constant(0), NamePolicy: policy,
				FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if got := VerifyRuntimeFact(w); got != tc.want {
				t.Fatalf("VerifyRuntimeFact = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOrderedIncrementMultipleWrites(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		source string
		value  int
		want   bool
	}{
		{"PRINTV ++USER_N,++USER_N", 0, true},
		{"PRINTV (++USER_N)+(++USER_N)", 0, true},
		{"PRINTFORM {++USER_N}{++USER_N}", 0, true},
		{"USER_R+=(++USER_N)+(++USER_N)", 0, true},
		{"POWER USER_R,++USER_N,++USER_N", 0, true},
		{"PRINTV ++USER_N,--USER_N", -2, true},
		{"PRINTV USER_N", -2, false},
		{"PRINTV ++USER_N,++USER_N", -1, false},
		{"PRINTV 0&&++USER_N,++USER_N", 0, false},
		{"PRINTV ++USER_N,++USER_R", 0, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", "SKIPDISP 0", "USER_N=-2", tc.source, "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			statement := RuntimeStatementPreservationWitness{Source: tc.source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow,
				Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}}}
			witness := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: tc.source, Fact: "USER_N", Target: "USER_N", Previous: Constant(-2), Value: Constant(tc.value), NamePolicy: policy,
				FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if got := VerifyRuntimeFact(witness); got != tc.want {
				t.Fatalf("VerifyRuntimeFact = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCompoundSelfIncrementAuthenticatesFinalWrite(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		source string
		value  int
		want   bool
	}{
		{"USER_N*=USER_N++", 1, true},
		{"USER_N*=++USER_N", 2, true},
		{"USER_N+=USER_N++", 2, true},
		{"USER_N+=++USER_N", 3, true},
		{"USER_N<<=USER_N++", 2, true},
		{"USER_N/=USER_N++", 2, true},
		{"USER_N/=USER_N++", 1, false},
		{"USER_N/=++USER_N", 1, true},
		{"USER_N/=++USER_N", 0, false},
		{"USER_N%=USER_N++", 0, true},
		{"USER_N*=USER_N++", 2, false},
		{"USER_N/=--USER_N", 0, false},
		{"USER_N*=USER_R++", 1, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", "USER_N=1", tc.source, "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			statement := RuntimeStatementPreservationWitness{Source: tc.source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow,
				Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}}}
			witness := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: tc.source, Fact: "USER_N", Target: "USER_N", Previous: Constant(1), Value: Constant(tc.value), NamePolicy: policy,
				FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if got := VerifyRuntimeFact(witness); got != tc.want {
				t.Fatalf("VerifyRuntimeFact = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCompoundIndexIncrementChecksBothEvaluations(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		source          string
		previous, value int
		want            bool
	}{
		{"USER_A:USER_N++ *= 2", 1, 3, true},
		{"USER_A:(USER_N++) *= 2", 1, 3, true},
		{"USER_A:++USER_N *= 2", 0, 2, true},
		{"USER_A:USER_N++ *= 2", 3, 5, false},
		{"USER_A:++USER_N *= 2", 2, 4, false},
		{"USER_A:USER_N++ *= 2", 1, 2, false},
		{"USER_A:USER_N++ += 2", 1, 3, false},
		{"USER_A:USER_N++ += 2", 1, 2, true},
		{"USER_A:++USER_N -= 2", 1, 2, true},
		{"USER_A:USER_N++ /= 2", 1, 3, true},
		{"USER_A:USER_N++ %= 2", 1, 3, true},
		{"USER_A:USER_N++ /= 0", 1, 3, false},
		{"USER_A:USER_N++ *= USER_R++", 1, 3, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", "#DIM USER_A,4", tc.source, "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			statement := RuntimeStatementPreservationWitness{Source: tc.source, Fact: "USER_N", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow,
				Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}, {Name: "USER_A", Source: "#DIM USER_A,4"}}}
			witness := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: tc.source, Fact: "USER_N", Target: "USER_N", Previous: Constant(tc.previous), Value: Constant(tc.value), NamePolicy: policy,
				FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if got := VerifyRuntimeFact(witness); got != tc.want {
				t.Fatalf("VerifyRuntimeFact = %v, want %v", got, tc.want)
			}
		})
	}
}
