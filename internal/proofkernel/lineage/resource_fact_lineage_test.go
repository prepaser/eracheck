package lineage

import "testing"

const testResourceMapItemsFact = "$STATE:MAP:items"

func verifyTestResourceFactLineage(witness ResourceFactLineageWitness) bool {
	witness.CFG.Profile = EngineEmueraEM
	witness.Transitions = append([]ResourceFactTransition(nil), witness.Transitions...)
	for index := range witness.Transitions {
		transition := &witness.Transitions[index]
		if transition.Witness.Engine == EngineCommon {
			transition.Witness.Engine = EngineEmueraEM
		}
		if transition.PreserveResource != nil {
			preserved := *transition.PreserveResource
			if preserved.Engine == EngineCommon {
				preserved.Engine = EngineEmueraEM
			}
			transition.PreserveResource = &preserved
		}
	}
	return VerifyResourceFactLineage(witness)
}

func TestResourceSourcePreservesFamilyBindsBuiltinSpelling(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{"readonly builtin", "C = RAND(3) + 1", true},
		{"scalar assignment", "C = 1", true},
		{"exact user spelling", "C = abs(1)", false},
		{"exact builtin spelling", "C = ABS(1)", true},
		{"unknown call", "C = UNKNOWN(1)", false},
		{"formatted source", `C = STRFORM("{GDISPOSE(0)}")`, false},
		{"dynamic variable source", `C = GETVAR("A:GDISPOSE(0)")`, false},
		{"dynamic variable write", `C = VARSETEX("A:GDISPOSE(0)", 1)`, false},
		{"resource mutation", "GSETCOLOR(0, 1, 0, 0)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ResourceSourcePreservesFamily(test.source, "graphics", policy, defaultSyntaxPolicy(), nil, EngineEmueraEM); got != test.want {
				t.Fatalf("preserves = %t, want %t for %q", got, test.want, test.source)
			}
		})
	}
}

func TestResourceExistencePreservedByContentOperations(t *testing.T) {
	for _, test := range []struct {
		family, source string
		want           bool
	}{
		{"map", `MAP_HAS "d","key"`, true},
		{"map", `USER_N=MAP_HAS("d","key")`, true},
		{"map", `MAP_SET "d","key","value"`, true},
		{"map", `USER_N=MAP_HAS("d",TOSTR(MAP_RELEASE("d")))`, false},
		{"map", `MAP_RELEASE "d"`, false},
		{"xml", `USER_N=XML_GET(1,"/r")`, true},
		{"xml", `XML_EXIST 2`, true},
		{"xml", `XML_RELEASE 1`, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			if got := ResourceSourcePreservesFamily(test.source, test.family, NamePolicy{}, defaultSyntaxPolicy(), nil, EngineEmueraEM); got != test.want {
				t.Fatalf("preserves = %t, want %t", got, test.want)
			}
		})
	}
}

func TestResourceFactLineageAuthenticatesBranchExistenceEdges(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: `IF SPRITECREATED("icon")`},
		{Source: `PRINTL "present"`},
		{Source: "ELSE"},
		{Source: `PRINTL "absent"`},
		{Source: "ENDIF"},
	}}
	witness := ResourceFactLineageWitness{
		CFG: certificate, Node: 1, Fact: "$STATE:SPRITE:ICON", Value: Constant(1),
		Edges: []ResourceFactEdgeTransition{{
			From: 0, To: 1, Source: certificate.Nodes[0].Source,
			Family: "sprite", Key: "ICON", Value: Constant(1),
		}},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("true existence edge was rejected")
	}
	witness.Value = Constant(0)
	witness.Node = 3
	witness.Edges[0].Value = Constant(0)
	witness.Edges[0].To = 3
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("false existence edge was rejected")
	}
	for _, mutate := range []func(*ResourceFactLineageWitness){
		func(w *ResourceFactLineageWitness) { w.Edges[0].To = 1 },
		func(w *ResourceFactLineageWitness) { w.Edges[0].Value = Constant(1) },
		func(w *ResourceFactLineageWitness) { w.Edges[0].Source = `IF MAP_EXIST("icon")` },
		func(w *ResourceFactLineageWitness) { w.Edges[0].Key = "OTHER" },
	} {
		mutated := witness
		mutated.Edges = append([]ResourceFactEdgeTransition(nil), witness.Edges...)
		mutate(&mutated)
		if verifyTestResourceFactLineage(mutated) {
			t.Fatalf("mutated branch witness accepted: %#v", mutated)
		}
	}
}

func TestResourceFactSIFSkip(t *testing.T) {
	const source = `SIF SPRITECREATED("icon")`
	nodes := []Node{{Source: source}, {Source: "IF ARG"}, {Source: "PRINTL nested"}, {Source: "ENDIF"}, {Source: "PRINTL after"}}
	cert := CFGCertificate{Nodes: nodes, Profile: EngineEmueraEM}
	compiled := Compile(cert)
	edge := ResourceFactEdgeTransition{From: 0, To: 3, Source: source, Family: "sprite", Key: "ICON", Value: Constant(0)}
	if !validResourceFactEdge(edge, "sprite", "ICON", nodes, compiled, cert) {
		t.Fatalf("SIF skip lost the absence fact, successors %v", compiled.Successors(0))
	}
	edge.Value = Constant(1)
	if validResourceFactEdge(edge, "sprite", "ICON", nodes, compiled, cert) {
		t.Fatal("SIF skip accepted the presence fact")
	}
}

func TestResourceFactPartsPreservesTrailingSpriteWhitespace(t *testing.T) {
	for _, test := range []struct {
		suffix  string
		profile EngineProfile
		want    bool
	}{
		{suffix: " ", profile: EngineCommon, want: true},
		{suffix: "\t", profile: EngineCommon, want: true},
		{suffix: "\u3000", profile: EngineCommon, want: false},
		{suffix: "\u00a0", profile: EngineCommon, want: false},
		{suffix: "\u3000", profile: EngineEmueraEM, want: true},
	} {
		family, key, ok := resourceFactParts("$STATE:SPRITE:ICON"+test.suffix, test.profile)
		if ok != test.want || test.want && (family != "sprite" || key != "ICON"+test.suffix) {
			t.Errorf("resourceFactParts trailing suffix %q profile %v = %q, %q, %v", test.suffix, test.profile, family, key, ok)
		}
	}
}

func TestResourceFactLineagePreservesTrailingSpriteKey(t *testing.T) {
	suffix := " "
	certificate := CFGCertificate{Nodes: []Node{
		{Source: `IF SPRITECREATED("icon ")`},
		{Source: `PRINTL "present"`},
		{Source: "ELSE"},
		{Source: `PRINTL "absent"`},
		{Source: "ENDIF"},
	}}
	witness := ResourceFactLineageWitness{
		CFG: certificate, Node: 1, Fact: "$STATE:SPRITE:ICON" + suffix, Value: Constant(1),
		Edges: []ResourceFactEdgeTransition{{
			From: 0, To: 1, Source: certificate.Nodes[0].Source,
			Family: "sprite", Key: "ICON" + suffix, Value: Constant(1),
		}},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("trailing sprite key lineage was rejected")
	}
}

func TestResourceFactLineageAuthenticatesJoinedNodeTransitions(t *testing.T) {
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF FLAG"},
		{Source: `MAP_CREATE("items")`},
		{Source: "ELSE"},
		{Source: `MAP_CREATE("items")`},
		{Source: "ENDIF"},
		{Source: `IF MAP_EXIST("items")`},
	}}
	witness := ResourceFactLineageWitness{
		CFG: certificate, Node: 5, Fact: testResourceMapItemsFact, Value: Constant(1),
		Transitions: []ResourceFactTransition{
			{Node: 0, Preserve: true},
			{Node: 1, Witness: ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Value: Constant(1)}},
			{Node: 2, Preserve: true},
			{Node: 3, Witness: ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Value: Constant(1)}},
			{Node: 4, Preserve: true},
		},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("equivalent branch transitions were rejected at join")
	}
	for _, mutate := range []func(*ResourceFactLineageWitness){
		func(w *ResourceFactLineageWitness) { w.Transitions = w.Transitions[:4] },
		func(w *ResourceFactLineageWitness) { w.Transitions[3].Witness.Key = "other" },
		func(w *ResourceFactLineageWitness) { w.Transitions[3].Witness.Source = `MAP_RELEASE("items")` },
	} {
		mutated := witness
		mutated.Transitions = append([]ResourceFactTransition(nil), witness.Transitions...)
		mutate(&mutated)
		if verifyTestResourceFactLineage(mutated) {
			t.Fatalf("mutated joined lineage accepted: %#v", mutated)
		}
	}
}

func TestResourceFactLineageFailsClosedForAmbiguousConditionsAndLoops(t *testing.T) {
	base := ResourceFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: `IF MAP_EXIST(NAME)`}, {Source: `PRINTL "present"`}, {Source: "ENDIF"},
		}},
		Node: 1, Fact: testResourceMapItemsFact, Value: Constant(1),
		Edges: []ResourceFactEdgeTransition{{From: 0, To: 1, Source: `IF MAP_EXIST(NAME)`, Family: "map", Key: "items", Value: Constant(1)}},
	}
	if verifyTestResourceFactLineage(base) {
		t.Fatal("dynamic existence key was accepted")
	}
	base.CFG = CFGCertificate{Nodes: []Node{{Source: `IF MAP_EXIST("items")`}, {Source: "GOTO loop"}, {Source: "$loop"}}}
	base.Node = 1
	base.Edges = []ResourceFactEdgeTransition{{From: 0, To: 1, Source: `IF MAP_EXIST("items")`, Family: "map", Key: "items", Value: Constant(1)}}
	if verifyTestResourceFactLineage(base) {
		t.Fatal("cyclic lineage was accepted")
	}
}

func TestResourceFactLineageAuthenticatesHelperTransitions(t *testing.T) {
	token := runtimeFactCallPostTokens(t)["resource"]
	witness := ResourceFactLineageWitness{
		CFG:  CFGCertificate{Nodes: []Node{{Source: "CALL SETM"}, {Source: `IF MAP_EXIST("items")`}}},
		Node: 1, Fact: testResourceMapItemsFact, Value: Constant(1),
		Transitions: []ResourceFactTransition{{
			Node: 0,
			Call: &RuntimeFactCallWitness{
				Site: CallSiteWitness{Source: "CALL SETM", Command: "CALL", Target: "SETM", Profile: EngineEmueraEM},
				Fact: testResourceMapItemsFact, Value: Constant(1), Post: token, Revision: token.SourceRevision(), PostKind: RuntimeFactCallPostResource,
			},
		}},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("certified helper resource post was rejected")
	}
	for _, mutate := range []func(*ResourceFactLineageWitness){
		func(w *ResourceFactLineageWitness) { w.CFG.Nodes[0].Source = "CALL OTHER" },
		func(w *ResourceFactLineageWitness) { w.Transitions[0].Call.Site.Optional = true },
		func(w *ResourceFactLineageWitness) { w.Transitions[0].Call.Site.Tail = true },
		func(w *ResourceFactLineageWitness) { w.Transitions[0].Call.Post = SummaryPostToken{} },
	} {
		mutated := witness
		mutated.CFG.Nodes = append([]Node(nil), witness.CFG.Nodes...)
		mutated.Transitions = append([]ResourceFactTransition(nil), witness.Transitions...)
		call := *witness.Transitions[0].Call
		mutated.Transitions[0].Call = &call
		mutate(&mutated)
		if verifyTestResourceFactLineage(mutated) {
			t.Fatalf("mutated helper witness accepted: %#v", mutated)
		}
	}
}

func TestResourceFactLineageAuthenticatesUnrelatedResourceTransitions(t *testing.T) {
	witness := ResourceFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: `MAP_CREATE("items")`},
			{Source: `MAP_RELEASE("other")`},
			{Source: `DT_RELEASE("table")`},
			{Source: `IF MAP_EXIST("items")`},
			{Source: "ENDIF"},
		}},
		Node: 3, Fact: testResourceMapItemsFact, Value: Constant(1),
		Transitions: []ResourceFactTransition{
			{Node: 0, Witness: ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Value: Constant(1)}},
			{Node: 1, PreserveResource: &ResourceStateWitness{Source: `MAP_RELEASE("other")`, Family: "map", Key: "other", Value: Constant(0)}},
			{Node: 2, Preserve: true},
		},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("unrelated resource transitions were rejected")
	}
	witness.Transitions[1].PreserveResource.Key = "items"
	if verifyTestResourceFactLineage(witness) {
		t.Fatal("same-resource preservation was accepted")
	}
}

func TestResourceFactLineagePreservesAcrossPriorExistenceBranches(t *testing.T) {
	nodes := []Node{
		{Source: `MAP_RELEASE "items"`}, {Source: `IF MAP_EXIST("items")`},
		{Source: `PRINTL dead`}, {Source: "ENDIF"}, {Source: `MAP_CREATE "items"`},
		{Source: `IF !MAP_EXIST("items")`}, {Source: `PRINTL dead`}, {Source: "ENDIF"},
		{Source: `MAP_RELEASE "other"`}, {Source: `IF MAP_EXIST("items")`},
		{Source: `PRINTL live`}, {Source: "ENDIF"},
	}
	witness := ResourceFactLineageWitness{
		CFG: CFGCertificate{Nodes: nodes}, Node: 9, Fact: testResourceMapItemsFact, Value: Constant(1),
		Transitions: []ResourceFactTransition{
			{Node: 0, Witness: ResourceStateWitness{Source: nodes[0].Source, Family: "map", Key: "items", Value: Constant(0)}},
			{Node: 1, Preserve: true}, {Node: 2, Preserve: true}, {Node: 3, Preserve: true},
			{Node: 4, Witness: ResourceStateWitness{Source: nodes[4].Source, Family: "map", Key: "items", Value: Constant(1)}},
			{Node: 5, Preserve: true}, {Node: 6, Preserve: true}, {Node: 7, Preserve: true},
			{Node: 8, PreserveResource: &ResourceStateWitness{Source: nodes[8].Source, Family: "map", Key: "other", Value: Constant(0)}},
		},
	}
	if !verifyTestResourceFactLineage(witness) {
		t.Fatal("prior existence branches discarded an exact resource state")
	}
}

func TestResourceFactLineageRejectsMutatingCondition(t *testing.T) {
	witness := ResourceFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: `MAP_CREATE("items")`},
			{Source: `IF MAP_RELEASE("items")`},
			{Source: `IF MAP_EXIST("items")`},
		}},
		Node: 2, Fact: testResourceMapItemsFact, Value: Constant(1),
		Transitions: []ResourceFactTransition{
			{Node: 0, Witness: ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Value: Constant(1)}},
			{Node: 1, Preserve: true},
		},
	}
	if verifyTestResourceFactLineage(witness) {
		t.Fatal("resource-mutating condition preserved prior state")
	}
}
