package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeCFGSourceBinding(t *testing.T) {
	names := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	authority, _ := dynamicMethodAuthority(t, names, []string{"@MAIN", "FLAG:0=2", "PRINTV FLAG:0", "RETURN"}, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	cfg := function.CFG
	assignment, use := -1, -1
	for i, node := range cfg.Nodes {
		switch node.Source {
		case "FLAG:0=2":
			assignment = i
		case "PRINTV FLAG:0":
			use = i
		}
	}
	if assignment < 0 || use < 0 {
		t.Fatalf("missing source nodes: %+v", cfg.Nodes)
	}
	statement := RuntimeStatementPreservationWitness{
		Source: cfg.Nodes[use].Source, SourceNode: use, FunctionOwner: "MAIN", Fact: "OTHER",
		NamePolicy: names, SyntaxPolicy: cfg.SyntaxPolicy,
	}
	if result := VerifyRuntimeStatementPreservationWithCFG(statement, cfg); !result.Certified {
		t.Fatalf("matching statement rejected: %+v", result)
	}
	lineage := RuntimeFactLineageWitness{
		CFG: cfg, Node: use, Fact: "$ARRAY:FLAG:0", Value: Constant(2),
		Transitions: []RuntimeFactTransition{{Node: assignment, Witness: RuntimeFactWitness{
			Kind: RuntimeFactDirectAssignment, Source: "FLAG:0=2", Fact: "$ARRAY:FLAG:0", Target: "FLAG:0",
			Value: Constant(2), NamePolicy: names, SyntaxPolicy: cfg.SyntaxPolicy,
		}}},
	}
	if result := DiagnoseRuntimeFactLineage(lineage); !result.Verified {
		t.Fatalf("matching lineage rejected: %+v", result)
	}
	modified := cfg
	modified.Nodes = append([]Node(nil), cfg.Nodes...)
	modified.Nodes[assignment].Source = "FLAG:0=1"
	lineage.CFG = modified
	lineage.Value = Constant(1)
	lineage.Transitions[0].Witness.Source = "FLAG:0=1"
	lineage.Transitions[0].Witness.Value = Constant(1)
	if result := DiagnoseRuntimeFactLineage(lineage); result.Verified {
		t.Fatalf("changed source authenticated: %+v", result)
	}
	modified = cfg
	modified.Nodes = append([]Node(nil), cfg.Nodes...)
	modified.Nodes[use].Source = "PRINTL value"
	statement.Source = modified.Nodes[use].Source
	if result := VerifyRuntimeStatementPreservationWithCFG(statement, modified); result.Certified {
		t.Fatalf("changed statement authenticated: %+v", result)
	}
	modified = cfg
	modified.Profile = EngineEmuera1824
	statement.Source = cfg.Nodes[use].Source
	if result := VerifyRuntimeStatementPreservationWithCFG(statement, modified); result.Certified {
		t.Fatalf("different profile authenticated: %+v", result)
	}
}

func TestCurrentSourcePreservesIdentifierWhitespace(t *testing.T) {
	names := NamePolicy{Configured: true, Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact}
	source := "\u00a0USER_V=0"
	authority, _ := dynamicMethodAuthority(t, names, []string{"@MAIN", source, "RETURN"}, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	var found bool
	for _, node := range function.CFG.Nodes {
		found = found || node.Source == source
	}
	if !found {
		t.Fatalf("source identifier changed: %+v", function.CFG.Nodes)
	}
	for _, test := range []struct {
		fact string
		want bool
	}{
		{"USER_V", true},
		{"\u00a0USER_V", false},
		{"$ARRAY:USER_V:0", true},
		{"$ARRAY:\u00a0USER_V:0", false},
	} {
		w := RuntimeStatementPreservationWitness{
			Source: source, Fact: test.fact, NamePolicy: names, SyntaxPolicy: function.SyntaxPolicy,
			Declarations: []MutationDeclaration{{Name: "\u00a0USER_V", Source: "#DIM \u00a0USER_V"}, {Name: "USER_V", Source: "#DIM USER_V"}},
		}
		if got := VerifyRuntimeStatementPreservation(w).Certified; got != test.want {
			t.Errorf("fact %q: certified=%t, want %t", test.fact, got, test.want)
		}
	}
}

func TestEvaluatedFormattedCallSourceBinding(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct {
		skip, source string
		want         bool
	}{
		{"0", "PRINTFORM {USER_F()}", true},
		{"1", "PRINTFORM {USER_F()}", false},
		{"0", "PRINTFORM {USER_F(1)}", false},
		{"0", "PRINTFORM \\@0?{USER_F()}#skip\\@", false},
	} {
		t.Run(tc.skip+"/"+tc.source, func(t *testing.T) {
			lines := []string{"@MAIN", "SKIPDISP " + tc.skip, tc.source, "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing MAIN")
			}
			for i, node := range function.CFG.Nodes {
				if node.Source != tc.source {
					continue
				}
				if got := CertifiesEvaluatedFormattedCall(function.CFG, i, "USER_F"); got != tc.want {
					t.Fatalf("certified = %v, want %v", got, tc.want)
				}
				modified := function.CFG
				modified.Profile = EngineEmuera1824
				if CertifiesEvaluatedFormattedCall(modified, i, "USER_F") {
					t.Fatal("different profile authenticated")
				}
				return
			}
			t.Fatal("missing statement")
		})
	}
}

func TestEvaluatedFormattedCallOccurrences(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	const call = "PRINTFORM {USER_F()}"
	lines := []string{"@MAIN", "SKIPDISP 0", call, "SKIPDISP 1", call, "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing MAIN")
	}
	prepared := PrepareFormattedCallVerifier(function.CFG)
	var calls []int
	for i, node := range function.CFG.Nodes {
		if node.Source == call {
			calls = append(calls, i)
		}
	}
	if len(calls) != 2 || !prepared.Certifies(calls[0], "USER_F") || prepared.Certifies(calls[1], "USER_F") || prepared.Certifies(calls[0], "OTHER") {
		t.Fatalf("incorrect display state for repeated calls: %v", calls)
	}
	function.CFG.Nodes[calls[0]].Source = "PRINTFORM {OTHER()}"
	if prepared.Certifies(calls[0], "USER_F") {
		t.Fatal("modified source accepted")
	}
}

func TestSkippedFormattedCallOccurrences(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	const call = "PRINTFORM {USER_F()}"
	lines := []string{"@MAIN", "#DIM USER_Z", "SKIPDISP 1", call, "SKIPDISP 0", call, "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing MAIN")
	}
	var calls []int
	for i, node := range function.CFG.Nodes {
		if node.Source == call {
			calls = append(calls, i)
		}
	}
	if len(calls) != 2 {
		t.Fatalf("missing call occurrences: %v", calls)
	}
	w := RuntimeStatementPreservationWitness{Source: call, SourceNode: calls[0], FunctionOwner: "MAIN", Fact: "USER_Z", NamePolicy: policy, SyntaxPolicy: function.SyntaxPolicy}
	if result := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); !result.Certified {
		t.Fatalf("skipped occurrence not preserved: %+v", result)
	}
	w.SourceNode = calls[1]
	if result := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); result.Certified {
		t.Fatalf("evaluated occurrence incorrectly preserved: %+v", result)
	}
	w.SourceNode = calls[0]
	modified := function.CFG
	modified.Nodes = append([]Node(nil), function.CFG.Nodes...)
	modified.Nodes[calls[0]].Source = "PRINTFORM {OTHER()}"
	if result := VerifyRuntimeStatementPreservationWithCFG(w, modified); result.Certified {
		t.Fatalf("modified source accepted: %+v", result)
	}
	w.FunctionOwner = "OTHER"
	if result := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); result.Certified {
		t.Fatalf("foreign owner accepted: %+v", result)
	}
}

func TestNumericCallWitnessBindsActualValue(t *testing.T) {
	names := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	lines := []string{"@MAIN", "PRINTV USER_F(1)", "RETURN", "@USER_F(USER_A)", "#FUNCTION", "#DIM USER_A", "RETURNF USER_A"}
	authority, _ := dynamicMethodAuthority(t, names, lines, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing MAIN")
	}
	var statementID uint64
	for _, line := range function.SourceLines {
		if line.Source == lines[1] {
			statementID = line.ID
		}
	}
	if statementID == 0 {
		t.Fatal("missing call statement")
	}
	witness := application.CallSiteWitness{Authority: authority, Profile: function.CFG.Profile, NamePolicy: names, SyntaxPolicy: function.CFG.SyntaxPolicy, FunctionIdentity: function.CFG.FunctionIdentity, Statement: lines[1], StatementID: statementID, Command: "CALL", Target: "USER_F", Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualInvalid}}, Source: "CALL USER_F(1)"}
	if !application.VerifyCallSite(witness) {
		t.Fatal("source-matching argument rejected")
	}
	witness.Source = "CALL USER_F(0)"
	if application.VerifyCallSite(witness) {
		t.Fatal("changed argument accepted")
	}
}
