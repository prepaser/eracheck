package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestConstructionZeroRequiresUnavoidablePrefix(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, test := range []struct {
		name      string
		lines     []string
		statement string
		want      bool
	}{
		{"getnum", []string{"@MAIN", "#DIM USER_A,3", "#DIM USER_Z", "USER_Z=0", "SKIPDISP 1", `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, "RETURN"}, `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, true},
		{"replace", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", "SKIPDISP 1", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, true},
		{"arithmetic denominator", []string{"@MAIN", "#DIM USER_A,3", "#DIM USER_Z", "USER_Z=0", "SKIPDISP 1", `PRINTV GETNUM(USER_A,"test",1/(USER_Z+0))`, "RETURN"}, `PRINTV GETNUM(USER_A,"test",1/(USER_Z+0))`, true},
		{"two dependencies", []string{"@MAIN", "#DIM USER_Z", "#DIM USER_X", "USER_Z=1", "USER_X=1", "SKIPDISP 1", `PRINTS REPLACE("a","a","x",1/(USER_Z-USER_X))`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/(USER_Z-USER_X))`, true},
		{"nonzero denominator", []string{"@MAIN", "#DIM USER_Z", "USER_Z=1", `PRINTS REPLACE("a","a","x",1/(USER_Z+1))`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/(USER_Z+1))`, false},
		{"unassigned dependency", []string{"@MAIN", "#DIM USER_Z", "#DIM USER_X", "USER_Z=0", `PRINTS REPLACE("a","a","x",1/(USER_Z+USER_X))`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/(USER_Z+USER_X))`, false},
		{"mutating denominator", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", `PRINTS REPLACE("a","a","x",1/(USER_Z++))`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/(USER_Z++))`, false},
		{"independent local", []string{"@MAIN", "#DIM USER_Z", "#DIM USER_X", "USER_Z=0", "USER_X=1", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, true},
		{"reference write", []string{"@MAIN", "#DIM USER_Z", "#DIM REF USER_X", "USER_Z=0", "USER_X=1", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, false},
		{"earlier label", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", "$LABEL", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, false},
		{"branch", []string{"@MAIN", "#DIM USER_Z", "IF 1", "USER_Z=0", "ENDIF", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, false},
		{"later label", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "$LABEL", "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, true},
		{"unknown reference", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", `PRINTV GETNUM(USER_MISSING,"test",1/USER_Z)`, "RETURN"}, `PRINTV GETNUM(USER_MISSING,"test",1/USER_Z)`, false},
		{"wrong output type", []string{"@MAIN", "#DIM USER_A,3", "#DIM USER_Z", "USER_Z=0", `PRINTS GETNUM(USER_A,"test",1/USER_Z)`, "RETURN"}, `PRINTS GETNUM(USER_A,"test",1/USER_Z)`, false},
		{"mutation after zero", []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", "USER_Z=1", `PRINTS REPLACE("a","a","x",1/USER_Z)`, "RETURN"}, `PRINTS REPLACE("a","a","x",1/USER_Z)`, false},
		{"shadowed function", []string{"@MAIN", "#DIM USER_A,3", "#DIM USER_Z", "USER_Z=0", `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, "RETURN", "@GETNUM(ARG,ARGS,ARG:1)", "#FUNCTION", "RETURNF 0"}, `PRINTV GETNUM(USER_A,"test",1/USER_Z)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority, _ := dynamicMethodAuthority(t, policy, test.lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			at, statement := -1, uint64(0)
			for i, node := range function.CFG.Nodes {
				if node.Source == test.statement {
					at = i
				}
			}
			for _, line := range function.SourceLines {
				if line.Source == test.statement {
					statement = line.ID
				}
			}
			if got := CertifiesConstructionZero(function.CFG, at, statement, &shadow); got != test.want {
				t.Fatalf("construction witness = %v, want %v", got, test.want)
			}
			if test.want && CertifiesConstructionZero(function.CFG, at, statement, nil) {
				t.Fatal("missing function-shadow authority was accepted")
			}
		})
	}
}

func TestConstructionZeroBindsStatementIdentity(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	statement := `PRINTS REPLACE("a","a","x",1/USER_Z)`
	authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "#DIM USER_Z", "USER_Z=0", statement, statement, "RETURN"}, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	at := -1
	var sites []uint64
	for i, node := range function.CFG.Nodes {
		if node.Source == statement && at < 0 {
			at = i
		}
	}
	for _, line := range function.SourceLines {
		if line.Source == statement {
			sites = append(sites, line.ID)
		}
	}
	if len(sites) != 2 || !CertifiesConstructionZero(function.CFG, at, sites[0], &shadow) {
		t.Fatal("first construction site was not verified")
	}
	if CertifiesConstructionZero(function.CFG, at, sites[1], &shadow) {
		t.Fatal("a duplicate statement was accepted at the wrong site")
	}
}
