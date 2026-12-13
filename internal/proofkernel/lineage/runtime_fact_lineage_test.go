package lineage

import (
	"crypto/sha256"
	"fmt"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"reflect"
	"slices"
	"testing"
)

const (
	runtimeFactValueOne  = "VALUE = 1"
	runtimeFactValueZero = "VALUE = 0"
	runtimeFactValueTwo  = "VALUE = 2"
	runtimeFactBranch    = "IF FLAG"
	runtimeFactCheckOne  = "IF VALUE == 1"
	runtimeFactCallSetG  = "CALL SETG"
	runtimeFactResource  = "$STATE:MAP:items"
	runtimeFactTableOne  = "$ARRAY:TABLE:1"
	runtimeFactTargetOne = "TABLE:1"
	runtimeFactSetTable2 = "TABLE:2 = 3"
	runtimeFactFlag13    = "$ARRAY:FLAG:13"
)

func runtimeFactLineageDeclaration() []MutationDeclaration {
	return []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}
}

func TestRuntimeFactLineageRejectsQualifiedOwnerIdentityMismatch(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	witness := RuntimeFactLineageWitness{
		CFG:  CFGCertificate{FunctionIdentity: "fixture.erb:1:@MAIN", NamePolicy: policy, Nodes: []Node{{Source: "ARG@MAIN:0 = 1"}, {Source: "IF ARG:0 == 1"}}},
		Node: 1, Fact: "$ARRAY:ARG:0", Value: Constant(1),
		Transitions: []RuntimeFactTransition{{Node: 0, Witness: RuntimeFactWitness{
			Kind: RuntimeFactDirectAssignment, Source: "ARG@MAIN:0 = 1", Fact: "$ARRAY:ARG:0", Target: "ARG@MAIN:0", Value: Constant(1),
			FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy,
		}}},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatalf("matching owner was rejected: %#v", DiagnoseRuntimeFactLineage(witness))
	}
	witness.CFG.FunctionIdentity = "fixture.erb:1:@OTHER"
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("qualified witness from another outer function was accepted")
	}
}

func runtimeFactAssignment(node int, source string, value, previous Value) RuntimeFactTransition {
	return RuntimeFactTransition{Node: node, Witness: RuntimeFactWitness{
		Kind: RuntimeFactDirectAssignment, Source: source, Fact: "VALUE", Target: "VALUE",
		Value: value, Previous: previous, Declarations: runtimeFactLineageDeclaration(),
	}}
}

func runtimeFactPreserve(node int) RuntimeFactTransition {
	return RuntimeFactTransition{Node: node, Preserve: true}
}

func TestRuntimeFactMutationPreservationAuthenticatesDisjointTarget(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 3"}}
	valid := RuntimeFactMutationPreserveWitness{
		Source: runtimeFactSetTable2, Fact: runtimeFactTableOne, Target: "TABLE:2", Declarations: declarations,
	}
	if !VerifyRuntimeFactMutationPreservation(valid) {
		t.Fatal("disjoint exact element was rejected")
	}
	for _, mutate := range []func(*RuntimeFactMutationPreserveWitness){
		func(w *RuntimeFactMutationPreserveWitness) { w.Target = runtimeFactTargetOne },
		func(w *RuntimeFactMutationPreserveWitness) { w.Target = "TABLE" },
		func(w *RuntimeFactMutationPreserveWitness) { w.Source = "TABLE:FLAG:0 = 3" },
		func(w *RuntimeFactMutationPreserveWitness) { w.Source = "TABLE:2 = OPAQUE()" },
	} {
		witness := valid
		mutate(&witness)
		if VerifyRuntimeFactMutationPreservation(witness) {
			t.Fatalf("unsafe preservation accepted: %#v", witness)
		}
	}
}

func TestRuntimeFactMutationPreservationAuthenticatesDisjointScalar(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "OTHER", Source: "#DIM OTHER"}}
	valid := RuntimeFactMutationPreserveWitness{
		Source: "OTHER = 2", Fact: "VALUE", Target: "OTHER", Declarations: declarations,
	}
	if !VerifyRuntimeFactMutationPreservation(valid) {
		t.Fatal("disjoint scalar mutation was rejected")
	}
	for _, mutate := range []func(*RuntimeFactMutationPreserveWitness){
		func(w *RuntimeFactMutationPreserveWitness) { w.Target, w.Source = "VALUE", runtimeFactValueTwo },
		func(w *RuntimeFactMutationPreserveWitness) { w.Source = "OTHER = OPAQUE()" },
	} {
		witness := valid
		mutate(&witness)
		if VerifyRuntimeFactMutationPreservation(witness) {
			t.Fatalf("unsafe scalar preservation accepted: %#v", witness)
		}
	}
}

func TestScalarMutationPreservationReuse(t *testing.T) {
	witness := RuntimeFactMutationPreserveWitness{
		Source: "OTHER = 2", Fact: "VALUE", Target: "OTHER",
		Declarations: []MutationDeclaration{{Name: "OTHER", Source: "#DIM OTHER"}},
	}
	proof, ok := CertifyRuntimeScalarMutationPreservation(witness)
	if !ok || !proof.PreservesScalar("VALUE") || proof.PreservesScalar("OTHER") || proof.PreservesScalar("$ARRAY:OTHER:0") {
		t.Fatal("scalar preservation did not retain the mutation target")
	}
	for _, source := range []string{"OTHER = VALUE++", "OTHER = OPAQUE()", "VALUE = 2"} {
		witness.Source = source
		if _, ok := CertifyRuntimeScalarMutationPreservation(witness); ok {
			t.Fatalf("unsafe source certified: %s", source)
		}
	}
}

func TestRuntimeFactMutationPreservationSeparatesNonzeroOrdinaryElement(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE,3"}}
	valid := RuntimeFactMutationPreserveWitness{
		Source: "VALUE:1 = 2", Fact: "VALUE", Target: "VALUE:1", Declarations: declarations,
	}
	if !VerifyRuntimeFactMutationPreservation(valid) {
		t.Fatal("nonzero ordinary element was treated as the scalar alias")
	}
	for _, mutate := range []func(*RuntimeFactMutationPreserveWitness){
		func(w *RuntimeFactMutationPreserveWitness) { w.Target, w.Source = "VALUE:0", "VALUE:0 = 2" },
		func(w *RuntimeFactMutationPreserveWitness) {
			w.Declarations = []MutationDeclaration{{Name: "VALUE", Source: "#DIM CHARADATA VALUE,3"}}
		},
		func(w *RuntimeFactMutationPreserveWitness) {
			w.Declarations = []MutationDeclaration{{Name: "VALUE", Source: "#DIM REF VALUE,3"}}
		},
	} {
		invalid := valid
		mutate(&invalid)
		if VerifyRuntimeFactMutationPreservation(invalid) {
			t.Fatalf("unsafe scalar/element preservation accepted: %#v", invalid)
		}
	}
}

func TestRuntimeFactMutationTargetPreservationIgnoresRHSCall(t *testing.T) {
	witness := RuntimeFactMutationPreserveWitness{
		Source: "VALUE:1 = F()", Fact: "VALUE", Target: "VALUE:1",
		Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE,3"}},
	}
	if !VerifyRuntimeFactMutationTargetPreservation(witness) {
		t.Fatal("non-overlapping call-bearing target was rejected")
	}
	witness.Target, witness.Source = "VALUE:0", "VALUE:0 = F()"
	if VerifyRuntimeFactMutationTargetPreservation(witness) {
		t.Fatal("overlapping call-bearing target was accepted")
	}
}

func TestRuntimeFactMutationPreservationRejectsRHSMutation(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "OTHER", Source: "#DIM OTHER"},
		{Name: "VALUE", Source: "#DIM VALUE,3"},
	}
	for _, source := range []string{"OTHER = VALUE++", "OTHER = VALUE:0++"} {
		left, right, operator, ok := summarySourceAssignmentParts(source)
		if !ok || left != "OTHER" || right == "" || operator != "=" {
			t.Fatalf("assignment parts for %q = %q, %q, %q, %t", source, left, right, operator, ok)
		}
		witness := RuntimeFactMutationPreserveWitness{
			Source: source, Fact: "VALUE", Target: "OTHER", Declarations: declarations,
		}
		if !VerifyRuntimeFactMutationTargetPreservation(witness) {
			t.Fatalf("target-only proof rejected disjoint target: %s", source)
		}
		if VerifyRuntimeFactMutationPreservation(witness) {
			t.Fatalf("RHS mutation was accepted as preservation: %s", source)
		}
	}
	standalone := RuntimeFactMutationPreserveWitness{
		Source: "OTHER++", Fact: "VALUE", Target: "OTHER", Declarations: declarations,
	}
	if !VerifyRuntimeFactMutationPreservation(standalone) {
		t.Fatal("standalone disjoint increment was rejected")
	}
}

func TestRuntimeFactArrayIdentity(t *testing.T) {
	for _, test := range []struct {
		target string
		want   string
	}{
		{"VALUE", "VALUE"},
		{runtimeFactTargetOne, runtimeFactTableOne},
		{"TABLE:1:2", "$ARRAY:TABLE:1:2"},
		{"TABLE:INDEX", ""},
		{"", ""},
	} {
		if got := canonicalRuntimeFactTarget(test.target); got != test.want {
			t.Errorf("canonicalRuntimeFactTarget(%q) = %q, want %q", test.target, got, test.want)
		}
	}
	for _, test := range []struct {
		fact, target string
		want         bool
	}{
		{runtimeFactTableOne, runtimeFactTableOne, true},
		{runtimeFactTableOne, "$ARRAY:TABLE:2", false},
		{runtimeFactTableOne, "TABLE", true},
		{"TABLE", runtimeFactTableOne, true},
		{"VALUE", "OTHER", false},
	} {
		if got := runtimeFactTargetsOverlap(test.fact, test.target); got != test.want {
			t.Errorf("runtimeFactTargetsOverlap(%q, %q) = %v, want %v", test.fact, test.target, got, test.want)
		}
	}
}

func TestRuntimeFactLineagePreservesDisjointArrayMutation(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 3"}}
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "TABLE:1 = 2"},
			{Source: runtimeFactSetTable2},
			{Source: "IF TABLE:1 == 2"},
		}},
		Node: 2, Fact: runtimeFactTableOne, Value: Constant(2),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: "TABLE:1 = 2", Fact: runtimeFactTableOne,
				Target: runtimeFactTargetOne, Value: Constant(2), Declarations: declarations,
			}},
			{Node: 1, PreserveMutation: &RuntimeFactMutationPreserveWitness{
				Source: runtimeFactSetTable2, Fact: runtimeFactTableOne, Target: "TABLE:2", Declarations: declarations,
			}},
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("disjoint array mutation did not preserve lineage")
	}
	witness.Transitions[1].PreserveMutation.Fact = "$ARRAY:TABLE:2"
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("mismatched preservation fact was accepted")
	}
}

func TestRuntimeFactLineageAuthenticatesEveryConservativePredecessor(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: runtimeFactValueOne},
		{Source: runtimeFactBranch},
		{Source: runtimeFactValueOne},
		{Source: "ENDIF"},
		{Source: runtimeFactCheckOne},
	}}
	witness := RuntimeFactLineageWitness{
		CFG: certificate, Node: 4, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
			runtimeFactAssignment(2, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(3),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("all predecessor assignments were rejected")
	}
	for _, mutate := range []func(*RuntimeFactLineageWitness){
		func(w *RuntimeFactLineageWitness) { w.Transitions = w.Transitions[:3] },
		func(w *RuntimeFactLineageWitness) { w.Transitions[2].Witness.Value = Constant(2) },
		func(w *RuntimeFactLineageWitness) { w.CFG.Nodes[2].Source = runtimeFactValueTwo },
	} {
		mutated := witness
		mutated.Transitions = append([]RuntimeFactTransition(nil), witness.Transitions...)
		mutate(&mutated)
		if VerifyRuntimeFactLineage(mutated) {
			t.Fatal("mutated predecessor lineage was accepted")
		}
	}
}

func TestRuntimeFactLineageTraceAuthenticatesEveryOrigin(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne},
			{Source: runtimeFactBranch},
			{Source: runtimeFactValueOne},
			{Source: "ENDIF"},
			{Source: runtimeFactCheckOne},
		}},
		Node: 4, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
			runtimeFactAssignment(2, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(3),
		},
	}
	trace, ok := TraceRuntimeFactLineage(witness)
	if !ok || !VerifyRuntimeFactLineage(witness) || trace.Fact != "VALUE" || trace.Value != Constant(1) {
		t.Fatalf("trace = %#v, ok = %v", trace, ok)
	}
	root, ok := trace.Node(trace.Root)
	if !ok || root.Kind != RuntimeFactTraceJoin || root.CFGNode != 4 || len(trace.ParentIDs(root)) == 0 {
		t.Fatalf("root = %#v", root)
	}
	var origins []int
	for _, node := range trace.Nodes {
		if node.Kind == RuntimeFactTraceAssignment {
			origins = append(origins, node.CFGNode)
		}
	}
	slices.Sort(origins)
	if !reflect.DeepEqual(origins, []int{0, 2}) {
		t.Fatalf("origins = %v", origins)
	}
	again, ok := TraceRuntimeFactLineage(witness)
	if !ok || !reflect.DeepEqual(trace, again) {
		t.Fatal("lineage trace is not deterministic")
	}
	witness.Transitions[2].Witness.Value = Constant(2)
	if _, ok := TraceRuntimeFactLineage(witness); ok || VerifyRuntimeFactLineage(witness) {
		t.Fatal("mutated witness produced a trace")
	}
}

func TestRuntimeFactLineageFailureIdentifiesMissingTransition(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne},
			{Source: runtimeFactCheckOne},
		}},
		Node: 1, Fact: "VALUE", Value: Constant(1),
	}
	result := DiagnoseRuntimeFactLineage(witness)
	if result.Verified || result.Failure.Kind != RuntimeFactLineageMissingTransition || result.Failure.CFGNode != 0 {
		t.Fatalf("result = %#v", result)
	}
	if RuntimeFactLineageFailureName(result.Failure.Kind) != "missing-transition" {
		t.Fatalf("failure name = %q", RuntimeFactLineageFailureName(result.Failure.Kind))
	}
}

func TestRuntimeFactLineageFailureKeepsAuthenticatedFrontier(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne},
			{Source: runtimeFactBranch},
			{Source: runtimeFactValueOne},
			{Source: "ENDIF"},
			{Source: runtimeFactCheckOne},
		}},
		Node: 4, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
			runtimeFactAssignment(2, runtimeFactValueOne, Constant(1), Unknown()),
		},
	}
	result := DiagnoseRuntimeFactLineage(witness)
	if result.Verified || result.Failure.Kind != RuntimeFactLineageMissingTransition || result.Failure.CFGNode != 3 ||
		len(result.Trace.Nodes) == 0 || len(result.Failure.Frontier) == 0 {
		t.Fatalf("result = %#v", result)
	}
	for _, id := range result.Failure.Frontier {
		if _, ok := result.Trace.Node(id); !ok {
			t.Fatalf("invalid frontier %d in %#v", id, result)
		}
	}
}

func TestRuntimeFactLineageTraceUsesElseIfFalsePredecessor(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "FLAG", Source: "#DIM FLAG, 20"}}
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "FLAG:13 = 0"},
			{Source: "IF FLAG:4 == 4"},
			{Source: "FLAG:13 = 1024"},
			{Source: "ELSEIF FLAG:13 & 1024"},
			{Source: "PRINTL impossible"},
			{Source: "ENDIF"},
		}},
		Node: 3, Fact: runtimeFactFlag13, Value: Constant(0),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: "FLAG:13 = 0", Fact: runtimeFactFlag13,
				Target: "FLAG:13", Value: Constant(0), Declarations: declarations,
			}},
			{Node: 1, Preserve: true},
			{Node: 2, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: "FLAG:13 = 1024", Fact: runtimeFactFlag13,
				Target: "FLAG:13", Value: Constant(1024), Declarations: declarations,
			}},
		},
	}
	trace, ok := TraceRuntimeFactLineage(witness)
	if !ok {
		t.Fatal("ELSEIF false predecessor was rejected")
	}
	var origins []int
	for _, node := range trace.Nodes {
		if node.Kind == RuntimeFactTraceAssignment {
			origins = append(origins, node.CFGNode)
		}
	}
	if !slices.Equal(origins, []int{0}) {
		t.Fatalf("origins = %v; trace = %#v", origins, trace)
	}
}

func TestRuntimeFactCallTransitionsAuthenticateEveryPostKind(t *testing.T) {
	tokens := runtimeFactCallPostTokens(t)
	for _, test := range []struct {
		name string
		w    RuntimeFactCallWitness
	}{
		{
			name: "global",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: runtimeFactCallSetG, Command: "CALL", Target: "SETG"},
				Fact: "VALUE", Value: Constant(2), Post: tokens["global"], PostKind: RuntimeFactCallPostGlobal,
			},
		},
		{
			name: "global element",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETA", Command: "CALL", Target: "SETA"},
				Fact: runtimeFactTableOne, Value: Constant(4), Post: tokens["array"], PostKind: RuntimeFactCallPostGlobal,
			},
		},
		{
			name: "REF whole",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETR(OUT)", Command: "CALL", Target: "SETR", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "OUT"}}},
				Fact: "OUT", Value: Constant(2), Post: tokens["ref"], PostKind: RuntimeFactCallPostRef, Parameter: 0,
			},
		},
		{
			name: "REF element",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETE(OUT)", Command: "CALL", Target: "SETE", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "OUT"}}},
				Fact: "$ARRAY:OUT:1", Value: Constant(3), Post: tokens["element"], PostKind: RuntimeFactCallPostRefElement, Parameter: 0, Suffix: ":1",
			},
		},
		{
			name: "character",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETC", Command: "CALL", Target: "SETC"},
				Fact: "CHARANUM", Value: Constant(0), Post: tokens["character"], PostKind: RuntimeFactCallPostCharacterCount,
			},
		},
		{
			name: "resource",
			w: RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETM", Command: "CALL", Target: "SETM"},
				Fact: runtimeFactResource, Value: Constant(1), Post: tokens["resource"], PostKind: RuntimeFactCallPostResource,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.w.Revision = test.w.Post.SourceRevision()
			if !VerifyRuntimeFactCall(test.w) {
				t.Fatalf("call witness rejected: %#v", test.w)
			}
		})
	}
}

func TestRuntimeFactCallTransitionRejectsMutatedWitness(t *testing.T) {
	tokens := runtimeFactCallPostTokens(t)
	valid := RuntimeFactCallWitness{
		Site: CallSiteWitness{Source: runtimeFactCallSetG, Command: "CALL", Target: "SETG"},
		Fact: "VALUE", Value: Constant(2), Post: tokens["global"], Revision: tokens["global"].SourceRevision(), PostKind: RuntimeFactCallPostGlobal,
	}
	if !VerifyRuntimeFactCall(valid) {
		t.Fatal("valid call witness rejected")
	}
	for _, mutate := range []func(*RuntimeFactCallWitness){
		func(w *RuntimeFactCallWitness) { w.Site.Source = "CALL OTHER" },
		func(w *RuntimeFactCallWitness) { w.Site.Optional = true },
		func(w *RuntimeFactCallWitness) { w.Site.Tail = true },
		func(w *RuntimeFactCallWitness) { w.Fact = "OTHER" },
		func(w *RuntimeFactCallWitness) { w.Value = Constant(3) },
	} {
		mutated := valid
		mutate(&mutated)
		if VerifyRuntimeFactCall(mutated) {
			t.Fatal("mutated call witness accepted")
		}
	}
}

func TestRuntimeFactCallTransitionRequiresRevision(t *testing.T) {
	token := runtimeFactCallPostTokens(t)["global"]
	witness := RuntimeFactCallWitness{
		Site: CallSiteWitness{Source: runtimeFactCallSetG, Command: "CALL", Target: "SETG"},
		Fact: "VALUE", Value: Constant(2), Post: token, PostKind: RuntimeFactCallPostGlobal,
	}
	if VerifyRuntimeFactCall(witness) {
		t.Fatal("post-state without source revision was accepted")
	}
}

func TestRuntimeFactLineageAuthenticatesCallTransition(t *testing.T) {
	token := runtimeFactCallPostTokens(t)["global"]
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Profile: EngineEmueraEM, Nodes: []Node{
			{Source: runtimeFactBranch}, {Source: runtimeFactCallSetG}, {Source: "ELSE"},
			{Source: runtimeFactValueTwo}, {Source: "ENDIF"}, {Source: "IF VALUE == 2"},
		}},
		Node: 5, Fact: "VALUE", Value: Constant(2),
		Transitions: []RuntimeFactTransition{
			runtimeFactPreserve(0),
			{Node: 1, Call: &RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: runtimeFactCallSetG, Command: "CALL", Target: "SETG", Profile: EngineEmueraEM},
				Fact: "VALUE", Value: Constant(2), Post: token, Revision: token.SourceRevision(), PostKind: RuntimeFactCallPostGlobal,
			}},
			runtimeFactPreserve(2),
			runtimeFactAssignment(3, runtimeFactValueTwo, Constant(2), Unknown()),
			runtimeFactPreserve(4),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("call transition branch was rejected")
	}
	witness.Transitions[1].Call.Site.Target = "OTHER"
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("mutated call transition was accepted")
	}
}

func runtimeFactCallPostTokens(t *testing.T) map[string]SummaryPostToken {
	t.Helper()
	globalSource := "#DIM GLOBAL VALUE"
	globalDigest := sha256.Sum256([]byte(globalSource))
	arraySource := "#DIM GLOBAL TABLE, 2"
	arrayDigest := sha256.Sum256([]byte(arraySource))
	functions := []SummaryFunction{
		{
			Name: "SETG", Header: "@SETG", Profile: EngineEmueraEM, CFG: CFGCertificate{Nodes: []Node{{Source: runtimeFactValueTwo}, {Source: "RETURN"}}, Profile: EngineEmueraEM},
			ClaimGlobalValues:  map[string]Value{"VALUE": Constant(2)},
			GlobalDeclarations: []proofsource.GlobalDeclaration{{Identity: "global.erh:1", Source: globalSource, SHA256: fmt.Sprintf("%x", globalDigest)}},
		},
		{
			Name: "SETR", Header: "@SETR(ARG)", Profile: EngineEmueraEM, Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"},
			CFG: CFGCertificate{Nodes: []Node{{Source: "ARG = 2"}, {Source: "RETURN"}}, Profile: EngineEmueraEM}, ClaimRefValues: map[int]Value{0: Constant(2)},
		},
		{
			Name: "SETA", Header: "@SETA", Profile: EngineEmueraEM, CFG: CFGCertificate{Nodes: []Node{{Source: "TABLE:1 = 4"}, {Source: "RETURN"}}, Profile: EngineEmueraEM},
			ClaimGlobalValues:  map[string]Value{runtimeFactTableOne: Constant(4)},
			GlobalDeclarations: []proofsource.GlobalDeclaration{{Identity: "global.erh:2", Source: arraySource, SHA256: fmt.Sprintf("%x", arrayDigest)}},
		},
		{
			Name: "SETE", Header: "@SETE(ARG)", Profile: EngineEmueraEM, Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"},
			CFG: CFGCertificate{Nodes: []Node{{Source: "ARG:1 = 3"}, {Source: "RETURN"}}, Profile: EngineEmueraEM}, ClaimRefElements: map[int]map[string]Value{0: {":1": Constant(3)}},
		},
		{
			Name: "SETC", Header: "@SETC", Profile: EngineEmueraEM, CFG: CFGCertificate{Nodes: []Node{{Source: "DELALLCHARA"}, {Source: "RETURN"}}, Profile: EngineEmueraEM},
			CharacterCatalog: CharacterCatalog{Complete: true}, ClaimCharacterCount: Constant(0),
		},
		{
			Name: "SETM", Header: "@SETM", Profile: EngineEmueraEM, Declarations: []string{"#DIM LOCAL"},
			CFG: CFGCertificate{Nodes: []Node{{Source: `LOCAL = MAP_CREATE("items")`}, {Source: "RETURN"}}, Profile: EngineEmueraEM}, ClaimResources: map[string]Value{runtimeFactResource: Constant(1)},
		},
	}
	claims := VerifySummaryClaims(functions, nil)
	tokens := map[string]SummaryPostToken{
		"global": findSummaryPostToken(claims["SETG"].PostTokens, func(token SummaryPostToken) bool { return token.CertifiesGlobal("SETG", "VALUE", Constant(2)) }),
		"array": findSummaryPostToken(claims["SETA"].PostTokens, func(token SummaryPostToken) bool {
			return token.CertifiesGlobal("SETA", runtimeFactTableOne, Constant(4))
		}),
		"ref":       findSummaryPostToken(claims["SETR"].PostTokens, func(token SummaryPostToken) bool { return token.CertifiesRef("SETR", 0, Constant(2)) }),
		"element":   findSummaryPostToken(claims["SETE"].PostTokens, func(token SummaryPostToken) bool { return token.CertifiesRefElement("SETE", 0, ":1", Constant(3)) }),
		"character": findSummaryPostToken(claims["SETC"].PostTokens, func(token SummaryPostToken) bool { return token.CertifiesCharacterCount("SETC", Constant(0)) }),
		"resource": findSummaryPostToken(claims["SETM"].PostTokens, func(token SummaryPostToken) bool {
			return token.CertifiesResource("SETM", runtimeFactResource, Constant(1))
		}),
	}
	for _, name := range []string{"global", "array", "ref", "element", "character", "resource"} {
		if tokens[name] == (SummaryPostToken{}) {
			t.Fatalf("missing %s post token: %#v", name, claims)
		}
	}
	return tokens
}

func findSummaryPostToken(tokens []SummaryPostToken, matches func(SummaryPostToken) bool) SummaryPostToken {
	for _, token := range tokens {
		if matches(token) {
			return token
		}
	}
	return SummaryPostToken{}
}

func TestRuntimeFactLineageAuthenticatesIntervalHull(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactBranch},
			{Source: runtimeFactValueZero},
			{Source: "ELSE"},
			{Source: runtimeFactValueOne},
			{Source: "ENDIF"},
			{Source: "IF VALUE >= 0"},
		}},
		Node: 5, Fact: "VALUE", Value: Interval(0, 1),
		Transitions: []RuntimeFactTransition{
			runtimeFactPreserve(0),
			runtimeFactAssignment(1, runtimeFactValueZero, Constant(0), Unknown()),
			runtimeFactPreserve(2),
			runtimeFactAssignment(3, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(4),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("interval hull from authenticated branches was rejected")
	}
	witness.Value = Constant(1)
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("branch value outside the claimed bound was accepted")
	}
}

func TestRuntimeFactLineageAllowsOnlyReadOnlyConditionCalls(t *testing.T) {
	for _, test := range []struct {
		condition string
		want      bool
	}{
		{condition: "SIF GETBIT(FLAG, 0)", want: true},
		{condition: "SIF SIDE_EFFECT()", want: false},
	} {
		witness := RuntimeFactLineageWitness{
			CFG: CFGCertificate{Nodes: []Node{
				{Source: runtimeFactValueZero}, {Source: test.condition}, {Source: "VALUE += 1"}, {Source: runtimeFactCheckOne},
			}},
			Node: 3, Fact: "VALUE", Value: Interval(0, 1),
			Transitions: []RuntimeFactTransition{
				runtimeFactAssignment(0, runtimeFactValueZero, Constant(0), Unknown()),
				runtimeFactPreserve(1),
				runtimeFactAssignment(2, "VALUE += 1", Constant(1), Constant(0)),
			},
		}
		if got := VerifyRuntimeFactLineage(witness); got != test.want {
			t.Fatalf("%s lineage = %v, want %v", test.condition, got, test.want)
		}
	}
}

func TestRuntimeFactLineageRejectsAnalyzerPrunedBranchAndOpaqueCall(t *testing.T) {
	branch := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: "IF 0"},
			{Source: runtimeFactValueOne},
			{Source: "ENDIF"},
			{Source: runtimeFactCheckOne},
		}},
		Node: 3, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(1, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(2),
		},
	}
	if VerifyRuntimeFactLineage(branch) {
		t.Fatal("condition-pruned uninitialized branch was accepted")
	}
	call := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne}, {Source: "CALL SIDE_EFFECT"}, {Source: runtimeFactCheckOne},
		}},
		Node: 2, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1),
		},
	}
	if VerifyRuntimeFactLineage(call) {
		t.Fatal("opaque call preservation was accepted")
	}
}

func TestRuntimeFactLineageAuthenticatesCompoundPreviousValue(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne}, {Source: "VALUE += 2"}, {Source: "IF VALUE == 3"},
		}},
		Node: 2, Fact: "VALUE", Value: Constant(3),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactAssignment(1, "VALUE += 2", Constant(3), Constant(1)),
		},
	}
	if !VerifyRuntimeFactLineage(witness) {
		t.Fatal("compound fact lineage was rejected")
	}
	witness.Transitions[1].Witness.Previous = Constant(0)
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("forged compound predecessor was accepted")
	}
}

func TestRuntimeFactLineageRejectsCyclicPreservation(t *testing.T) {
	witness := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: runtimeFactValueOne}, {Source: "DO"}, {Source: runtimeFactCheckOne}, {Source: "LOOP"},
		}},
		Node: 2, Fact: "VALUE", Value: Constant(1),
		Transitions: []RuntimeFactTransition{
			runtimeFactAssignment(0, runtimeFactValueOne, Constant(1), Unknown()),
			runtimeFactPreserve(1), runtimeFactPreserve(3),
		},
	}
	if VerifyRuntimeFactLineage(witness) {
		t.Fatal("cyclic preservation was accepted")
	}
}

func FuzzRuntimeFactLineageTraceParity(f *testing.F) {
	f.Add(1, 1)
	f.Add(1, 2)
	f.Add(-1, -1)
	f.Fuzz(func(t *testing.T, assigned, claimed int) {
		assigned, claimed = assigned%10000, claimed%10000
		source := fmt.Sprintf("VALUE = %d", assigned)
		witness := RuntimeFactLineageWitness{
			CFG:  CFGCertificate{Nodes: []Node{{Source: source}, {Source: "IF VALUE"}}},
			Node: 1, Fact: "VALUE", Value: Constant(claimed),
			Transitions: []RuntimeFactTransition{{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: source, Fact: "VALUE", Target: "VALUE",
				Value: Constant(assigned), Declarations: runtimeFactLineageDeclaration(),
			}}},
		}
		_, traced := TraceRuntimeFactLineage(witness)
		if verified := VerifyRuntimeFactLineage(witness); traced != verified || verified != (assigned == claimed) {
			t.Fatalf("assigned=%d claimed=%d trace=%v bool=%v", assigned, claimed, traced, verified)
		}
	})
}
