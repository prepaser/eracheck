package lineage

import (
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	"math"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestRuntimeNestedIncrementSourceAuthority(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_S '= TOSTR(++USER_X)`
	lines := []string{"@MAIN", "#DIM USER_X", "#DIMS USER_S,3", "USER_X = 0", source, "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	statement := RuntimeStatementPreservationWitness{
		Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow,
		Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}, {Name: "USER_S", Source: "#DIMS USER_S,3"}},
	}
	valid := RuntimeFactWitness{
		Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
		NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN",
		NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement},
	}
	if !VerifyRuntimeFact(valid) {
		t.Fatal("source-authenticated nested increment rejected")
	}
	for name, mutate := range map[string]func(*RuntimeFactWitness){
		"wrong post-value":        func(w *RuntimeFactWitness) { w.Value = Constant(2) },
		"unknown previous":        func(w *RuntimeFactWitness) { w.Previous = Unknown() },
		"overflow":                func(w *RuntimeFactWitness) { w.Previous = Constant(math.MaxInt); w.Value = Constant(math.MinInt) },
		"foreign owner":           func(w *RuntimeFactWitness) { w.FunctionOwner = "OTHER" },
		"foreign identity":        func(w *RuntimeFactWitness) { w.FunctionIdentity = "OTHER:1:@MAIN" },
		"wrong target":            func(w *RuntimeFactWitness) { w.Target = "OTHER" },
		"missing nested evidence": func(w *RuntimeFactWitness) { w.NestedIncrement = nil },
		"unbound source": func(w *RuntimeFactWitness) {
			w.Source = `USER_S '= TOSTR(USER_X++)`
			w.NestedIncrement.Statement.Source = w.Source
		},
		"raw assignment": func(w *RuntimeFactWitness) {
			w.Source = `USER_S = TOSTR(++USER_X)`
			w.NestedIncrement.Statement.Source = w.Source
		},
		"guarded mutation": func(w *RuntimeFactWitness) {
			w.Source = `USER_S '= TOSTR(0 && ++USER_X)`
			w.NestedIncrement.Statement.Source = w.Source
		},
		"forged declaration":   func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.Declarations[0].Source = "#DIM USER_X,2" },
		"constant target":      func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.Declarations[0].Source = "#DIM CONST USER_X" },
		"ref destination":      func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.Declarations[1].Source = "#DIMS REF USER_S,0" },
		"missing authority":    func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.Authority = nil },
		"missing shadow proof": func(w *RuntimeFactWitness) { w.NestedIncrement.Statement.FunctionShadowAuthority = nil },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			copyStatement := statement
			copyStatement.Declarations = append([]MutationDeclaration(nil), statement.Declarations...)
			candidate.NestedIncrement = &RuntimeNestedIncrementWitness{Statement: copyStatement}
			mutate(&candidate)
			if VerifyRuntimeFact(candidate) {
				t.Fatalf("forged nested transition accepted: %+v", candidate)
			}
		})
	}
}

func TestRuntimeNestedIncrementChecksPreviousAndCFG(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_S '= TOSTR(++USER_X)`
	lines := []string{"@MAIN", "#DIM USER_X", "#DIMS USER_S,3", "USER_X = 0", source, "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	declarations := []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}, {Name: "USER_S", Source: "#DIMS USER_S,3"}}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM, Authority: authority, FunctionShadowAuthority: &shadow, Declarations: declarations}
	transition := RuntimeFactTransition{Node: 3, Witness: RuntimeFactWitness{
		Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
		NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement},
	}}
	w := RuntimeFactLineageWitness{CFG: function.CFG, Node: 4, Fact: "USER_X", Value: Constant(1), Transitions: []RuntimeFactTransition{
		runtimeFactPreserve(0), runtimeFactPreserve(1),
		{Node: 2, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "USER_X = 0", Fact: "USER_X", Target: "USER_X", Value: Constant(0), NamePolicy: policy, Declarations: declarations}},
		transition,
	}}
	if !VerifyRuntimeFactLineage(w) {
		t.Fatalf("valid transition rejected: %+v", DiagnoseRuntimeFactLineage(w))
	}
	w.Transitions[3].Witness.Previous = Constant(5)
	w.Transitions[3].Witness.Value = Constant(6)
	w.Value = Constant(6)
	if VerifyRuntimeFactLineage(w) {
		t.Fatal("forged previous value accepted")
	}
}

func TestRuntimeNestedIncrementRejectsShadowedBuiltin(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_S '= TOSTR(++USER_X)`
	lines := []string{"@MAIN", "#DIM USER_X", "#DIMS USER_S,3", source, "RETURN", "@TOSTR(ARG)", "#FUNCTIONS", `RETURNF "x"`}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}, {Name: "USER_S", Source: "#DIMS USER_S,3"}}}
	w := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
		NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
	if VerifyRuntimeFact(w) {
		t.Fatal("shadowed builtin accepted")
	}
}

func TestRuntimeNestedIncrementPrintVAndOverflow(t *testing.T) {
	for _, source := range []string{"PRINTV ABS(--USER_X)", "PRINTV ABS(USER_X++)"} {
		policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
		authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "#DIM USER_X", "SKIPDISP 0", source, "RETURN"}, nil)
		shadow, ok := authority.IssueFunctionShadowAuthority()
		if !ok {
			t.Fatal("missing shadow authority")
		}
		function, ok := engine.CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("missing source function")
		}
		statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
			Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}}
		w := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(1), Value: Constant(0),
			NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
		if source == "PRINTV ABS(USER_X++)" {
			w.Previous, w.Value = Constant(0), Constant(1)
		}
		if !VerifyRuntimeFact(w) {
			t.Fatal("source-authenticated print increment rejected")
		}
		if source == "PRINTV ABS(USER_X++)" {
			w.Previous, w.Value = Constant(math.MinInt), Constant(math.MinInt+1)
		} else {
			w.Previous, w.Value = Constant(math.MinInt+1), Constant(math.MinInt)
		}
		if VerifyRuntimeFact(w) {
			t.Fatal("ABS overflow accepted as a normal result")
		}
	}
}

func TestRuntimeNestedIncrementRejectsUnsupportedSource(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, source := range []string{
		`USER_S = TOSTR(++USER_X)`,
		`USER_S '= TOSTR(1 ? ++USER_X # 0)`,
		`USER_S '= TOSTR(++USER_X + 1)`,
		`USER_S '= TOSTR(++USER_X,1)`,
		`USER_S '= TOSTR(++USER_X) + TOSTR(++USER_X)`,
		`PRINTV ABS(--USER_X)+0`,
	} {
		t.Run(source, func(t *testing.T) {
			authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "#DIM USER_X", "#DIMS USER_S,3", source, "RETURN"}, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
				Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}, {Name: "USER_S", Source: "#DIMS USER_S,3"}}}
			w := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
				NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
			if VerifyRuntimeFact(w) {
				t.Fatal("unsupported source accepted")
			}
		})
	}
}

func TestRuntimeNestedIncrementUsesGlobalDeclarationAuthority(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_S '= TOSTR(++USER_X)`
	lines := []string{"@MAIN", "#DIMS USER_S,3", source, "RETURN"}
	globals := []proofsource.Line{{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_X", Active: true}}
	authority, _ := dynamicMethodAuthority(t, policy, lines, globals)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}, {Name: "USER_S", Source: "#DIMS USER_S,3"}}}
	w := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
		NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
	if !VerifyRuntimeFact(w) {
		t.Fatal("authenticated global declaration rejected")
	}
}

func TestRuntimeLoopConditionIncrement(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, source := range []string{"WHILE ++USER_X", "LOOP USER_X++"} {
		lines := []string{"@MAIN", "#DIM USER_X", source, "WEND", "RETURN"}
		if source == "LOOP USER_X++" {
			lines = []string{"@MAIN", "#DIM USER_X", "DO", source, "RETURN"}
		}
		authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
		shadow, ok := authority.IssueFunctionShadowAuthority()
		if !ok {
			t.Fatal("missing shadow authority")
		}
		function, ok := engine.CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("missing source function")
		}
		statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
			Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}}
		witness := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(-1), Value: Constant(0),
			NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN", NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement}}
		if !VerifyRuntimeFact(witness) {
			t.Fatalf("loop increment rejected: %s", source)
		}
		witness.Value = Constant(1)
		if VerifyRuntimeFact(witness) {
			t.Fatalf("incorrect loop increment accepted: %s", source)
		}
	}
}
