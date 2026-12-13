package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"slices"
	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const summaryRefArgDeclaration = "#DIM REF ARG"
const summarySetHeader = "@SET(ARG)"

func TestGlobalFormalBindingFootprintAndPost(t *testing.T) {
	target := mutation.MutationTarget{Kind: mutation.MutationGlobalElement, Name: "COUNT", Suffix: ":0"}
	function := SummaryFunction{
		Name: "SET", Header: "@SET(COUNT)", Parameters: []string{"COUNT"}, ParameterTargets: []string{"COUNT:0"},
		RefParameters: []bool{false}, ParameterDefaults: []string{""}, ParameterOptional: []bool{false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}, RequestCapability: true,
		ClaimMayReturn: true, ClaimEffects: summaryEffectEngine, ClaimMutations: []mutation.MutationTarget{target},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, []mutation.MutationTarget{target}) {
		t.Fatalf("binding footprint: %#v", verified)
	}
	if got, ok := verified.Capability.GlobalFormalBinding(0); !ok || got != "$ARRAY:COUNT:0" {
		t.Fatalf("binding post = %q, %v; fields=%b", got, ok, verified.Fields)
	}
	function.ClaimMutations = nil
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if _, ok := verified.Capability.GlobalFormalBinding(0); ok {
		t.Fatal("binding accepted with an omitted mutation claim")
	}
	function.ClaimMutations = []mutation.MutationTarget{target}
	function.CFG.Nodes = []graph.Node{{Source: "COUNT=1"}, {Source: "RETURN"}}
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if _, ok := verified.Capability.GlobalFormalBinding(0); ok {
		t.Fatal("binding accepted after a body mutation")
	}
}

func TestGlobalFormalCannotProducePureGate(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: "@SET(COUNT)", ReturnDirective: "#FUNCTION", Parameters: []string{"COUNT"}, ParameterTargets: []string{"COUNT:0"},
		RefParameters: []bool{false}, ParameterDefaults: []string{""}, ParameterOptional: []bool{false},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}},
		ClaimMayReturn: true, ClaimEffects: summaryEffectEngine, ClaimReturn: Constant(1),
		ClaimMutations:    []mutation.MutationTarget{{Kind: mutation.MutationGlobalElement, Name: "COUNT", Suffix: ":0"}},
		RequestCapability: true, RequestPureToken: true, RequestParameterizedGate: true, RequestBranchReturn: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.PureFunction.Valid() || verified.ParameterizedReturn.Name() != "" || verified.BranchReturn.Name() != "" || verified.LiteralReturn.Name() != "" {
		t.Fatal("global formal issued a pure gate")
	}
	if verified.Fields&SummaryPurity == 0 {
		t.Fatal("impure function purity classification was not certified")
	}
}

func TestNumericGlobalFormalUsesDeclarationTypeAndRank(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{"#DIM USER_G", true},
		{"#DIM USER_G, 2", true},
		{"#DIMS USER_G", false},
		{"#DIM USER_G, 2, 2", false},
		{"#DIM CHARADATA USER_G", false},
		{"#DIM USER_G, POWER(2,1)", true},
	} {
		function := SummaryFunction{GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("global.erh:1", tc.source)}}
		if got := summaryNumericGlobalFormal(function, "USER_G"); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.source, got, tc.want)
		}
	}
}

func TestVerifySummaryMutationFootprintFromSource(t *testing.T) {
	want := mutation.CanonicalMutationTargets([]mutation.MutationTarget{
		{Kind: mutation.MutationRefWhole, Parameter: 0},
		{Kind: mutation.MutationRefElement, Parameter: 0, Suffix: ":1"},
		{Kind: mutation.MutationGlobalWhole, Name: "VALUE"},
		{Kind: mutation.MutationGlobalElement, Name: "TABLE", Suffix: ":2"},
	})
	function := SummaryFunction{
		Name: "SET", Header: summarySetHeader, Declarations: []string{summaryRefArgDeclaration},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL VALUE"),
			testSummaryDeclaration("globals.erh:2", "#DIM GLOBAL TABLE, 3"),
		},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG = 1"},
			{Source: "ARG:1 = 2"},
			{Source: "VALUE = 3"},
			{Source: "TABLE:2 = 4"},
			{Source: "RETURN"},
		}},
		ClaimMayReturn: true,
		ClaimMutations: want,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint == 0 {
		t.Fatalf("footprint was not certified: %#v", verified)
	}
	if !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("kernel footprint = %#v, want %#v", verified.Mutations, want)
	}

	reordered := append([]mutation.MutationTarget(nil), want...)
	for left, right := 0, len(reordered)-1; left < right; left, right = left+1, right-1 {
		reordered[left], reordered[right] = reordered[right], reordered[left]
	}
	inputOrder := append([]mutation.MutationTarget(nil), reordered...)
	function.ClaimMutations = reordered
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint == 0 {
		t.Fatal("equivalent reordered mutation claim was not certified")
	}
	if !slices.Equal(reordered, inputOrder) {
		t.Fatal("verification mutated the caller's mutation claim")
	}

	function.ClaimMutations = want[:len(want)-1]
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint != 0 {
		t.Fatal("omitted source mutation was certified")
	}
	if !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("mismatched claim changed kernel footprint: %#v", verified.Mutations)
	}

	function.ClaimMutations = append(want, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: "FORGED"})
	if fields := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"].Fields; fields&SummaryMutationFootprint != 0 {
		t.Fatal("forged mutation was certified")
	}
}

func TestVerifySummaryMutationFootprintSubstitutesRefActual(t *testing.T) {
	calleeMutation := mutation.MutationTarget{Kind: mutation.MutationRefWhole, Parameter: 0}
	globalMutation := mutation.MutationTarget{Kind: mutation.MutationGlobalElement, Name: "TABLE", Suffix: ":2"}
	functions := []SummaryFunction{
		{
			Name: "SET", Header: summarySetHeader, Declarations: []string{summaryRefArgDeclaration},
			Parameters: []string{"ARG"}, RefParameters: []bool{true},
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "ARG = 7"}, {Source: "RETURN"},
			}},
			ClaimMayReturn: true, ClaimMutations: []mutation.MutationTarget{calleeMutation},
		},
		{
			Name: "WRAP", Header: "@WRAP",
			GlobalDeclarations: []proofsource.GlobalDeclaration{
				testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL TABLE, 4, 4"),
			},
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "CALL SET, TABLE:2"}, {Source: "RETURN"},
			}},
			Calls:          map[int][]SummaryCall{0: {{Target: "SET"}}},
			ClaimMayReturn: true, ClaimMutations: []mutation.MutationTarget{globalMutation},
		},
	}
	verified := VerifySummaryClaims(functions, nil)
	for _, name := range []string{"SET", "WRAP"} {
		if verified[name].Fields&SummaryMutationFootprint == 0 {
			t.Fatalf("%s footprint was not certified: %#v", name, verified[name])
		}
	}
	if !mutation.SameMutationTargets(verified["WRAP"].Mutations, []mutation.MutationTarget{globalMutation}) {
		t.Fatalf("substituted footprint = %#v", verified["WRAP"].Mutations)
	}
}

func TestVerifySummaryMutationFootprintIncludesBuiltinTarget(t *testing.T) {
	want := []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 0}}
	function := SummaryFunction{
		Name: "SHIFT", Header: "@SHIFT(ARG)", Declarations: []string{summaryRefArgDeclaration},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARRAYSHIFT ARG, 1, 0"}, {Source: "RETURN"},
		}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimMutations: want,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SHIFT"]
	if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("builtin mutation footprint = %#v", verified)
	}
}

func TestVerifyDynamicNamedSetterMutationFootprintRejectsOmissionAndForgery(t *testing.T) {
	want := mutation.CanonicalMutationTargets(unknownMutableMutations)
	function := SummaryFunction{
		Name: "SET", Header: "@SET",
		Profile: value.EngineEmueraEM,
		CFG: graph.CFGCertificate{Profile: value.EngineEmueraEM, Nodes: []graph.Node{
			{Source: `SETVAR "VALUE", 1`}, {Source: "RETURN"},
		}},
		ClaimEffects: summaryEffectEngine, ClaimWrites: summaryUnknownMutableWrite,
		ClaimMayReturn: true, ClaimMutations: want,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&(SummaryWrites|SummaryMutationFootprint) != SummaryWrites|SummaryMutationFootprint {
		t.Fatalf("dynamic setter mutation was not certified: %#v", verified)
	}
	if !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("kernel footprint = %#v, want %#v", verified.Mutations, want)
	}

	function.ClaimMutations = want[:len(want)-1]
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint != 0 {
		t.Fatal("omitted dynamic mutation was certified")
	}
	if !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("omitted claim changed kernel footprint: %#v", verified.Mutations)
	}

	function.ClaimMutations = append(want, mutation.MutationTarget{Kind: mutation.MutationGlobalWhole, Name: "FORGED"})
	if fields := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"].Fields; fields&SummaryMutationFootprint != 0 {
		t.Fatal("forged dynamic mutation was certified")
	}
}

func TestVerifyArrayCopyDynamicDestinationWidensMutationFootprint(t *testing.T) {
	want := mutation.CanonicalMutationTargets(unknownMutableMutations)
	function := SummaryFunction{
		Name: "COPY", Header: "@COPY", Profile: value.EngineEmueraEM,
		CFG: graph.CFGCertificate{Profile: value.EngineEmueraEM, Nodes: []graph.Node{
			{Source: `ARRAYCOPY "SRC", DEST`}, {Source: "RETURN"},
		}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimMutations: want,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["COPY"]
	if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("dynamic ARRAYCOPY mutation was not widened: %#v", verified)
	}
}

func TestSystemVariableArraysAreNotCallsAndKeepPreciseMutations(t *testing.T) {
	if contract, ok := summaryWritableSystemVariable("FLAG"); !ok || contract.storage != systemVariableGlobal {
		t.Fatalf("FLAG contract = %#v, modeled=%t", contract, ok)
	}
	want := mutation.CanonicalMutationTargets([]mutation.MutationTarget{
		{Kind: mutation.MutationGlobalElement, Name: "FLAG", Suffix: ":1"},
		{Kind: mutation.MutationGlobalWhole, Name: "TFLAG"},
		{Kind: mutation.MutationGlobalElement, Name: "CFLAG", Suffix: ":0:2"},
	})
	function := SummaryFunction{
		Name: "SET", Header: "@SET",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "FLAG:1 = 2"},
			{Source: "TFLAG:X = 3"},
			{Source: "CFLAG:0:2 = 4"},
			{Source: "RETURN"},
		}},
		ClaimMayReturn: true, ClaimMutations: want,
	}
	expressions := newSummaryExpressionCache()
	op := compileSummarySourceOperation(function.CFG.Nodes[0], expressions)
	if !op.assignment.valid || !op.assignment.target.expression.valid() {
		t.Fatalf("FLAG assignment = %#v", op)
	}
	context := newSummaryMutationContext(function, map[string]summaryState{"SET": {}})
	flagMutation := []mutation.MutationTarget{{Kind: mutation.MutationGlobalElement, Name: "FLAG", Suffix: ":1"}}
	if got := context.appendClassified(nil, op.assignment.target.expression); !mutation.SameMutationTargets(got, flagMutation) {
		t.Fatalf("classified FLAG mutation = %#v", got)
	}
	program := compileSummaryProgram(function, map[string]summaryState{"SET": {}}, expressions)
	if !verifySummarySignature(function) || program.writes != 0 {
		t.Fatalf("system variable program signature=%t writes=%d operations=%#v", verifySummarySignature(function), program.writes, program.operations)
	}
	if !mutation.SameMutationTargets(program.footprint, want) {
		t.Fatalf("compiled system variable footprint = %#v", program.footprint)
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if !verified.CallClaims {
		t.Fatal("system variable arrays were classified as calls")
	}
	if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("system variable mutation footprint = %#v", verified)
	}
}

func TestUncertifiedExternalMutationFootprintFailsClosed(t *testing.T) {
	function := SummaryFunction{
		Name: "WRAP", Header: "@WRAP(ARG)", Declarations: []string{summaryRefArgDeclaration},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "CALL SET, ARG"}, {Source: "RETURN"},
		}},
		Calls:          map[int][]SummaryCall{0: {{Target: "SET"}}},
		ClaimMayReturn: true,
	}
	external := map[string]*SummaryCapability{"SET": nil}
	verified := VerifySummaryClaims([]SummaryFunction{function}, external)["WRAP"]
	if verified.Fields&SummaryMutationFootprint != 0 {
		t.Fatal("caller footprint was certified through uncertified external footprint")
	}
	if !mutation.SameMutationTargets(verified.Mutations, unknownMutableMutations) {
		t.Fatalf("uncertified external footprint = %#v", verified.Mutations)
	}
}

func TestMutationFootprintRequiresSourceBoundRefSignature(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: summarySetHeader, Declarations: nil,
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG = 1"}, {Source: "RETURN"},
		}},
		ClaimMayReturn: true,
		ClaimMutations: []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 0}},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryMutationFootprint != 0 {
		t.Fatal("REF footprint was certified without source declaration")
	}
	if !mutation.SameMutationTargets(verified.Mutations, unknownMutableMutations) {
		t.Fatalf("unbound signature footprint = %#v", verified.Mutations)
	}
}

func TestRecursiveElementMutationFootprintWidens(t *testing.T) {
	want := []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 0}}
	function := SummaryFunction{
		Name: "LOOP", Header: "@LOOP(ARG)", Declarations: []string{summaryRefArgDeclaration},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG:0 = 1"},
			{Source: "CALL LOOP, ARG:1"},
			{Source: "RETURN"},
		}},
		Calls:          map[int][]SummaryCall{1: {{Target: "LOOP"}}},
		ClaimMayReturn: true, ClaimMutations: want,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["LOOP"]
	if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, want) {
		t.Fatalf("recursive footprint = %#v", verified)
	}
}
