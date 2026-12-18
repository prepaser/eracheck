package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func formAliasCFG(t *testing.T, texts []string) graph.CFGCertificate {
	t.Helper()
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
	context := graph.NewContext(catalog)
	t.Cleanup(context.Release)
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	cfg := function.CFG
	cfg.Authority = authority
	return cfg
}

func TestFormAliasRequiresSourceBoundOrdinaryArray(t *testing.T) {
	for _, tc := range []struct {
		name, declaration string
		want              bool
	}{
		{"string scalar", "#DIMS USER_S", true},
		{"string array", "#DIMS USER_S, 2", true},
		{"numeric array", "#DIM USER_S, 2", true},
		{"character data", "#DIMS CHARADATA USER_S, 2", false},
		{"reference", "#DIMS REF USER_S", false},
		{"two-dimensional", "#DIMS USER_S, 2, 2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@MAIN", tc.declaration, `USER_S '= "SET"`, "CALLFORM %USER_S:0%", "RETURN"}
			cfg := formAliasCFG(t, texts)
			w := FormTargetWitness{CFG: cfg, Header: "@MAIN", Profile: EngineEmueraEM}
			fact := FormFact{Name: "$ARRAY:USER_S:0", Value: String("SET"), Auth: "test", Present: true}
			origin := RuntimeFactLineageWitness{CFG: cfg, Fact: "USER_S", Value: String("SET")}
			if got := authenticateFormAlias(w, fact, origin); got != tc.want {
				t.Fatalf("zero alias = %v, want %v", got, tc.want)
			}
			if !tc.want {
				return
			}
			fact.Name, origin.Fact = "USER_S", "$ARRAY:USER_S:0"
			if !authenticateFormAlias(w, fact, origin) {
				t.Fatal("reverse alias rejected")
			}
			for _, wrong := range []string{"$ARRAY:USER_S:1", "$ARRAY:USER_S:0:0", "$ARRAY:OTHER:0", "USER_S"} {
				origin.Fact = wrong
				if authenticateFormAlias(w, fact, origin) {
					t.Fatalf("forged origin %q accepted", wrong)
				}
			}
			origin.Fact = "$ARRAY:USER_S:0"
			origin.CFG.Authority = nil
			if authenticateFormAlias(w, fact, origin) {
				t.Fatal("unbound origin accepted")
			}
			origin.CFG = cfg
			w.CFG.FunctionIdentity = "MAIN.ERB:1:@OTHER"
			if authenticateFormAlias(w, fact, origin) {
				t.Fatal("wrong owner accepted")
			}
		})
	}
}

func TestFormAliasProofUsesTheAuthenticatedOrigin(t *testing.T) {
	texts := []string{"@MAIN", "#DIMS USER_S", `USER_S '= "SET"`, "CALLFORM %USER_S:0%", "RETURN"}
	cfg := formAliasCFG(t, texts)
	var write, call int = -1, -1
	for i, node := range cfg.Nodes {
		switch node.Source {
		case texts[2]:
			write = i
		case texts[3]:
			call = i
		}
	}
	if write < 0 || call < 0 {
		t.Fatalf("missing statements: %+v", cfg.Nodes)
	}
	origin := RuntimeFactLineageWitness{
		CFG: cfg, Node: call, Fact: "USER_S", Value: String("SET"),
		Transitions: []RuntimeFactTransition{
			{Node: write, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: texts[2],
				Fact: "USER_S", Target: "USER_S", Value: String("SET"),
				Declarations: []MutationDeclaration{{Name: "USER_S", Source: texts[1]}}, NamePolicy: cfg.NamePolicy}},
			{Node: call, PreserveStatement: &RuntimeStatementPreservationWitness{Source: texts[3], Fact: "USER_S"}},
		},
	}
	witness := FormTargetWitness{
		CFG: cfg, Node: call, Target: "SET", Header: "@MAIN", Profile: EngineEmueraEM,
		Facts:    []FormFact{{Name: "$ARRAY:USER_S:0", Value: String("SET"), Auth: "test", Present: true}},
		Lineages: []RuntimeFactLineageWitness{origin}, Context: cfg.Authority.Context(), RequireSourceDeclarations: true,
	}
	if IssueFormTargetProof(witness) == nil {
		t.Fatal("verified alias was rejected")
	}
	witness.Facts[0].Value = String("OTHER")
	if IssueFormTargetProof(witness) != nil {
		t.Fatal("forged value was accepted")
	}
}

func TestRuntimeFactAliasesAreBoundToSource(t *testing.T) {
	texts := []string{"@MAIN", "#DIMS USER_S, 2", `USER_S:0 '= "SET"`, "RETURN"}
	cfg := formAliasCFG(t, texts)
	w := RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: texts[2], Fact: "USER_S",
		Target: "USER_S:0", Value: String("SET"), Declarations: []MutationDeclaration{{Name: "USER_S", Source: texts[1]}},
		FunctionIdentity: cfg.FunctionIdentity, FunctionOwner: "MAIN", NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy,
		Profile: cfg.Profile, Authority: cfg.Authority}
	if !lineage.VerifyRuntimeFact(w) {
		t.Fatal("valid source alias rejected")
	}
	for _, mutate := range []func(*RuntimeFactWitness){
		func(w *RuntimeFactWitness) { w.Authority = nil },
		func(w *RuntimeFactWitness) { w.FunctionOwner = "OTHER" },
		func(w *RuntimeFactWitness) { w.FunctionIdentity = "MAIN.ERB:1:@OTHER" },
		func(w *RuntimeFactWitness) { w.Fact = "$ARRAY:USER_S:1" },
	} {
		invalid := w
		mutate(&invalid)
		if lineage.VerifyRuntimeFact(invalid) {
			t.Fatalf("invalid proof accepted: %+v", invalid)
		}
	}
}

func TestQualifiedSystemZeroAliasBindsBothFunctions(t *testing.T) {
	texts := []string{"@MAIN", "RETURN", "@OTHER", "RETURN"}
	cfg := formAliasCFG(t, texts)
	authority := cfg.Authority
	for _, name := range []string{"LOCAL", "LOCALS", "ARG", "ARGS"} {
		for _, owner := range []string{"MAIN", "OTHER"} {
			base := name + "@" + owner
			if !authority.OrdinaryZeroAlias(cfg.FunctionIdentity, base, "$ARRAY:"+base+":0") {
				t.Errorf("qualified alias %s rejected", base)
			}
			if authority.OrdinaryZeroAlias(cfg.FunctionIdentity, base, "$ARRAY:"+base+":1") ||
				authority.OrdinaryZeroAlias(cfg.FunctionIdentity, base, "$ARRAY:"+name+"@MISSING:0") {
				t.Errorf("unrelated location accepted for %s", base)
			}
		}
		if authority.OrdinaryZeroAlias(cfg.FunctionIdentity, name+"@MISSING", "$ARRAY:"+name+"@MISSING:0") {
			t.Errorf("unknown function accepted for %s", name)
		}
	}
}

func TestRemoteLocalZeroAliasRequiresSlotProof(t *testing.T) {
	for _, name := range []string{"LOCAL", "ARG", "LOCALS", "ARGS"} {
		for _, indexed := range []bool{false, true} {
			base := name + "@OTHER"
			target, fact := base, "$ARRAY:"+base+":0"
			if indexed {
				target, fact = base+":0", base
			}
			value, rhs, op := Constant(1), "1", "="
			if name == "LOCALS" || name == "ARGS" {
				value, rhs, op = String("SET"), `"SET"`, "'="
			}
			texts := []string{"@MAIN", target + " " + op + " " + rhs, "RETURN", "@OTHER", "RETURN"}
			cfg := formAliasCFG(t, texts)
			authority := cfg.Authority
			shapes, ok := authority.VariableShapes()
			if !ok {
				t.Fatal("missing shapes")
			}
			sizes := NewVariableSizeCatalogWithAvailability(map[string][]int{}, nil, nil)
			slot, ok := IssueSystemSlotProof(sizes, shapes, authority, "MAIN", base, cfg.FunctionIdentity, 2)
			if !ok {
				t.Fatalf("%s: missing slot proof", target)
			}
			w := RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: texts[1], Target: target, Fact: fact,
				Value: value, FunctionIdentity: cfg.FunctionIdentity, FunctionOwner: "MAIN", NamePolicy: cfg.NamePolicy,
				SyntaxPolicy: cfg.SyntaxPolicy, Profile: EngineEmueraEM, Authority: authority, SystemSlot: &slot}
			if !lineage.VerifyRuntimeFact(w) {
				t.Errorf("%s: valid slot alias rejected", target)
			}
			write := w
			write.Fact = base
			if indexed {
				write.Fact = "$ARRAY:" + base + ":0"
			}
			preservation := lineage.RuntimeFactMutationPreserveWitness{
				Source: texts[1], Fact: "$ARRAY:" + name + ":0", Target: target,
				NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy, Write: &write,
			}
			if !lineage.VerifyRuntimeFactMutationPreservation(preservation) {
				t.Errorf("%s: different function location not preserved", target)
			}
			preservation.Fact = base
			if lineage.VerifyRuntimeFactMutationPreservation(preservation) {
				t.Errorf("%s: same destination incorrectly preserved", target)
			}
			preservation.Fact = "$ARRAY:" + name + ":0"
			write.Authority = nil
			if lineage.VerifyRuntimeFactMutationPreservation(preservation) {
				t.Errorf("%s: unverified write accepted", target)
			}
			w.Fact = "$ARRAY:" + base + ":1"
			if lineage.VerifyRuntimeFact(w) {
				t.Errorf("%s: wrong index accepted", target)
			}

		}
	}
}

func TestCurrentLocalWritePreservesRemoteSlot(t *testing.T) {
	for _, name := range []string{"LOCAL", "ARG", "LOCALS", "ARGS"} {
		target := name + "@MAIN:0"
		value, rhs, op := Constant(1), "1", "="
		if name == "LOCALS" || name == "ARGS" {
			value, rhs, op = String("SET"), `"SET"`, "'="
		}
		texts := []string{"@MAIN", target + " " + op + " " + rhs, "RETURN", "@OTHER", "RETURN"}
		cfg := formAliasCFG(t, texts)
		authority := cfg.Authority
		write := RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: texts[1], Target: target, Fact: "$ARRAY:" + name + ":0",
			Value: value, FunctionIdentity: cfg.FunctionIdentity, FunctionOwner: "MAIN", NamePolicy: cfg.NamePolicy,
			SyntaxPolicy: cfg.SyntaxPolicy, Profile: EngineEmueraEM, Authority: authority}
		preservation := lineage.RuntimeFactMutationPreserveWitness{Source: texts[1], Target: target, Fact: "$ARRAY:" + name + "@OTHER:0",
			NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy, Write: &write}
		if !lineage.VerifyRuntimeFactMutationPreservation(preservation) {
			t.Errorf("%s: remote slot not preserved", target)
		}
		preservation.Fact = name
		if lineage.VerifyRuntimeFactMutationPreservation(preservation) {
			t.Errorf("%s: same slot incorrectly preserved", target)
		}

	}
}
