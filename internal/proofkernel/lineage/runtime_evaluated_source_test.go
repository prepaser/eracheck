package lineage

import (
	"strings"
	"testing"
)

func TestEvaluatedSourcePreservation(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`IF STRFORM("plain text") == ""`, true},
		{`IF STRFORM("{ABS(1)}") == "1"`, true},
		{`IF GETVAR("FLAG:1")`, true},
		{`IF GETVARS("STR:1") == ""`, true},
		{`IF GETVAR("FLAG")`, false},
		{`IF GETVARS("FLAG:1") == ""`, false},
		{`IF GETVAR("FLAG:USER()")`, false},
		{`IF GETVAR(NAME)`, false},
		{`IF @"{ABS(1)}" == "1"`, true},
		{`IF @"{SETVAR("VALUE", 2)}" == "1"`, false},
		{`PRINTFORMS "literal {ABS(2)}"`, true},
		{`PRINTFORMS NAME`, false},
		{`PRINTFORMS "{USER()}"`, false},
		{`PRINTFORM raw USER() {ABS(2)}`, true},
		{`PRINTFORM {ABS(2), 5}`, true},
		{`PRINTFORM {ABS(2), USER()}`, false},
		{`PRINTFORM %"text"%`, true},
		{`PRINTFORM %STRFORM("{SETVAR(\"VALUE\", 2)}")%`, false},
		{`PRINTFORM \{USER()} \%USER()%`, false},
		{`PRINTFORM \{USER()} \%USER()\%`, true},
		{`PRINTFORM {ABS(2)`, false},
		{`PRINTFORM {ABS(2))}`, false},
		{`PRINTFORM {1} {USER()}`, false},
		{`PRINTFORM {USER:0}`, false},
		{`IF @"{USER:0}" == ""`, false},
		{`PRINTFORM \@1?safe#unsafe\@`, true},
		{`PRINTFORM \@1?safe#safe\@`, true},
		{`PRINTFORM \@FLAG?safe#safe\@`, true},
		{`PRINTFORM \@1?{ABS(1)}#literal\@`, true},
		{`PRINTFORM \@1?{USER()}#literal\@`, false},
		{`PRINTFORM \@1?literal#{USER()}\@`, true},
		{`PRINTFORM \@0?{USER()}#literal\@`, true},
		{`PRINTFORM \@FLAG?literal#{USER()}\@`, false},
		{`PRINTFORM \@1?escaped \# text#literal\@`, true},
		{`PRINTFORM \@FLAG?prefix \@1?left#right\@#suffix\@`, true},
		{`PRINTFORM \@1?\@2?x#y\@#z\@`, true},
		{`PRINTFORM ***`, false},
		{`IF STRFORM(@"{USER()}") == ""`, false},
		{`IF STRFORM(@"plain") == ""`, false},
		{`IF @"{1}" +`, false},
		{`IF @"unterminated`, false},
		{`IF @"{1 +}" == ""`, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: test.source, Fact: "VALUE"})
			if result.Certified != test.want {
				t.Fatalf("got %+v, want certified=%v", result, test.want)
			}
		})
	}
}

func TestEvaluatedSourceConstructionAndMarkers(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "USER_S", Source: "#DIMS USER_S,2"}}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`PRINTFORM \@0?{XML_GET()}#skip\@`, false},
		{`PRINTFORM \@1?skip#{XML_GET()}\@`, false},
		{`PRINTFORM \@0?{ABS("x")}#skip\@`, false},
		{`PRINTFORM \@1?{ABS("x")}#skip\@`, false},
		{`PRINTFORM \@1?{ABS("x" + "y")}#skip\@`, false},
		{`PRINTFORM \@1?{ABS(TOSTR(1))}#skip\@`, false},
		{`PRINTFORM \@1?{ABS(USER_S)}#skip\@`, false},
		{`PRINTFORM \@1?{ABS(1)}#skip\@`, true},
		{`PRINTFORM \@0?{XML_GET("<r/>","/r")}#skip\@`, true},
		{`PRINTV 0 && STRLENS(@"\@0?{XML_GET()}#ok\@")`, false},
		{`PRINTV STRLENS("__ERA\CHECK_FORMAT_0__") + (0 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}"))`, true},
		{`PRINTV STRLENS("ordinary") + (0 && STRLENS(@"{XML_GET("<root/>","/root",USER_S:1,4)}"))`, true},
	} {
		t.Run(test.source, func(t *testing.T) {
			w := RuntimeStatementPreservationWitness{Source: test.source, Fact: "$ARRAY:USER_S:0", Profile: EngineEmueraEM, profileBound: true, Declarations: declarations}
			if got := VerifyRuntimeStatementPreservation(w); got.Certified != test.want {
				t.Fatalf("certified = %v, want %v: %+v", got.Certified, test.want, got)
			}
		})
	}
}

func TestEvaluatedSourceSkipsCallOrdinals(t *testing.T) {
	source := `PRINTV ((1-1) && ABS(1)) || (F(TABLE,1)+STRLENS(STRFORM("x")))`
	sources := runtimeRefExpressionSource{7: source}
	actual := runtimeRefExpressionActual()
	bundle, token := runtimeRefExpressionClaims(t)
	ref, ok := BindRuntimeRefExpressionPreservationAt(sources, 7, actual.Expression, actual, bundle, 0)
	if !ok {
		t.Fatal("cannot bind read-only call")
	}
	w := RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE", Calls: []RuntimeExpressionCallPreservationWitness{{
		Target: "F", Token: token, Revision: token.SourceRevision(), Ref: &ref,
	}}}
	if result := VerifyRuntimeStatementPreservation(w); !result.Certified {
		t.Fatalf("skipped call changed source ordinal: %+v", result)
	}
}

func TestEvaluatedSourceCallCapabilities(t *testing.T) {
	tokens := preservationTokens(t)
	for _, source := range []string{`PRINTFORM {SAFE(1)}`, `IF @"{SAFE(1)}" == ""`, `IF STRFORM("{SAFE(1)}") == ""`} {
		w := RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE",
			Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: tokens["safe"], Revision: tokens["safe"].SourceRevision()}}}
		if got := VerifyRuntimeStatementPreservation(w); !got.Certified {
			t.Fatalf("valid capability rejected for %s: %+v", source, got)
		}
		w.Calls[0].Token = tokens["write"]
		if got := VerifyRuntimeStatementPreservation(w); got.Certified {
			t.Fatalf("forged capability accepted: %s", source)
		}
		w.Calls = nil
		if got := VerifyRuntimeStatementPreservation(w); got.Certified {
			t.Fatalf("missing capability accepted: %s", source)
		}
	}
}

func TestEvaluatedSourcePreservationRejectsExpressionMutations(t *testing.T) {
	for _, source := range []string{
		`PRINTFORM {VALUE++}`,
		`PRINTS @"{VALUE++}"`,
		`PRINTV (@"{1}" == "") + VALUE++`,
		`PRINTV (@"{1}" == "1") ? VALUE++ # 0`,
	} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"}); result.Certified {
			t.Fatalf("expression mutation was preserved: %s", source)
		}
	}
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: `PRINTFORM \@1?literal#{VALUE++}\@`, Fact: "VALUE"}); !result.Certified {
		t.Fatalf("inactive conditional mutation was not skipped: %+v", result)
	}
}

func TestEvaluatedSourceNamedDeclaration(t *testing.T) {
	w := RuntimeStatementPreservationWitness{Source: `IF GETVAR("TABLE:1")`, Fact: "VALUE",
		Declarations: []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 2"}}}
	if got := VerifyRuntimeStatementPreservation(w); !got.Certified {
		t.Fatalf("valid named read: %+v", got)
	}
	for _, declaration := range []string{"#DIM REF TABLE, 0", "#DIMS TABLE, 2", "#DIM OTHER, 2", "#DIM TABLE, 1, 1"} {
		w.Declarations[0].Source = declaration
		if got := VerifyRuntimeStatementPreservation(w); got.Certified {
			t.Fatalf("unauthenticated named read: %s", declaration)
		}
	}
}

func TestEvaluatedSourceAuthenticatedVariableString(t *testing.T) {
	lineage := RuntimeFactLineageWitness{
		CFG: CFGCertificate{Nodes: []Node{
			{Source: `NAME '= "plain"`},
			{Source: "IF 1"},
			{Source: "ENDIF"},
			{Source: "PRINTFORMS NAME"},
		}},
		Node: 3, Fact: "NAME", Value: String("plain"),
		Transitions: []RuntimeFactTransition{
			{Node: 0, Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: `NAME '= "plain"`, Fact: "NAME", Target: "NAME",
				Value: String("plain"), Declarations: []MutationDeclaration{{Name: "NAME", Source: "#DIMS NAME"}},
			}},
			{Node: 1, Preserve: true},
			{Node: 2, Preserve: true},
			{Node: 3, Preserve: true},
		},
	}
	w := RuntimeStatementPreservationWitness{Source: "PRINTFORMS NAME", Fact: "VALUE",
		SourceNode: 3, SourceDigest: RuntimeSourceDigest(lineage.CFG),
		StringFacts: []RuntimeStringFactWitness{{Name: "NAME", UseNode: 3, Lineage: lineage}}}
	if got := VerifyRuntimeStatementPreservation(w); !got.Certified {
		t.Fatalf("authenticated variable string rejected: %+v", got)
	}
	getLineage := lineage
	getLineage.CFG.Nodes = append([]Node(nil), lineage.CFG.Nodes...)
	getLineage.CFG.Nodes[0].Source = `NAME '= "TEXT"`
	getLineage.CFG.Nodes[3].Source = `IF GETVARS(NAME)`
	getLineage.Value = String("TEXT")
	getLineage.Transitions = append([]RuntimeFactTransition(nil), lineage.Transitions...)
	getLineage.Transitions[0].Witness.Source = `NAME '= "TEXT"`
	getLineage.Transitions[0].Witness.Value = String("TEXT")
	getWitness := w
	getWitness.Source = `IF GETVARS(NAME)`
	getWitness.Declarations = []MutationDeclaration{{Name: "TEXT", Source: "#DIMS TEXT"}}
	getWitness.SourceDigest = RuntimeSourceDigest(getLineage.CFG)
	getWitness.SourceNode = 3
	getWitness.StringFacts = []RuntimeStringFactWitness{{Name: "NAME", UseNode: 3, Lineage: getLineage}}
	if got := VerifyRuntimeStatementPreservation(getWitness); !got.Certified {
		t.Fatalf("authenticated GETVARS target rejected: %+v", got)
	}
	for _, mutate := range []func(*RuntimeStatementPreservationWitness){
		func(w *RuntimeStatementPreservationWitness) {
			w.StringFacts[0].Lineage.Value = String(`PRINTL "forged"`)
		},
		func(w *RuntimeStatementPreservationWitness) { w.StringFacts[0].UseNode = 1 },
		func(w *RuntimeStatementPreservationWitness) { w.StringFacts[0].Lineage.Fact = "OTHER" },
		func(w *RuntimeStatementPreservationWitness) {
			w.SourceDigest = RuntimeSourceDigest(CFGCertificate{Nodes: []Node{{Source: "OTHER"}}})
		},
	} {
		copy := w
		copy.StringFacts = append([]RuntimeStringFactWitness(nil), w.StringFacts...)
		copy.StringFacts[0].Lineage = w.StringFacts[0].Lineage
		mutate(&copy)
		if got := VerifyRuntimeStatementPreservation(copy); got.Certified {
			t.Fatalf("forged variable string accepted: %+v", copy)
		}
	}
	stale := w
	stale.SourceNode = 4
	stale.StringFacts = append([]RuntimeStringFactWitness(nil), w.StringFacts...)
	stale.StringFacts[0].Lineage.CFG.Nodes = append(stale.StringFacts[0].Lineage.CFG.Nodes,
		Node{Source: "PRINTFORMS NAME"})
	stale.SourceDigest = RuntimeSourceDigest(stale.StringFacts[0].Lineage.CFG)
	if got := VerifyRuntimeStatementPreservation(stale); got.Certified {
		t.Fatal("stale identical source node was accepted")
	}
}

func FuzzEvaluatedSourceHiddenWrite(f *testing.F) {
	for _, n := range []uint8{0, 1, 4, 31, 255} {
		f.Add(n, false)
		f.Add(n, true)
	}
	f.Fuzz(func(t *testing.T, count uint8, writes bool) {
		n := int(count % 16)
		expression := "ABS(1)"
		if writes {
			expression = `SETVAR("VALUE", 2)`
		}
		source := "PRINTFORM " + strings.Repeat("{1}", n) + "{" + expression + "}"
		got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"})
		if got.Certified == writes {
			t.Fatalf("hidden write=%v: %+v", writes, got)
		}
	})
}

func TestEvaluatedSourceClassification(t *testing.T) {
	for source, want := range map[string]bool{
		`PRINTL @"{SETVAR("VALUE", 1)}"`: false,
		`IF ABS(1)`:                      false,
		`IF STRFORM("{1}") == "1"`:       true,
		`IF GETVAR("FLAG:0")`:            true,
		`PRINTFORMS NAME`:                true,
		`IF @"{1}" == "1"`:               true,
		`USER_S '= "\\@1?{1/0}#safe\\@"`: false,
		`USER_S '= "@\"{1}"`:             false,
		`IF "@\"" == @"{1}"`:             true,
	} {
		if got := RuntimeStatementEvaluatesSource(source); got != want {
			t.Fatalf("classification %q = %v", source, got)
		}
	}
}

func TestStaticAtStringsDoNotBecomeEvaluatedSource(t *testing.T) {
	for _, source := range []string{
		`SIF DT_CELL_GET(@"records", LOCAL, "severity", 1) <= 0`,
		`DT_CELL_SET @"records", LOCAL, "severity", VALUE, 1`,
		`IF @"plain" == "plain"`,
	} {
		if RuntimeStatementEvaluatesSource(source) {
			t.Fatalf("static @ string classified as evaluated source: %q", source)
		}
	}
	witness := RuntimeStatementPreservationWitness{
		Source: `SIF DT_CELL_GET(@"records", LOCAL, "severity", 1) <= 0`, Fact: "VALUE", Profile: EngineEmueraEM,
	}
	if result := VerifyRuntimeStatementPreservation(witness); !result.Certified {
		t.Fatalf("static DataTable argument blocked unrelated fact preservation: %#v", result)
	}
}

func TestStaticAtStringsKeepDynamicBoundaries(t *testing.T) {
	for _, content := range []string{`{USER()}`, `%USER()%`, `\@1?left#right\@`, `***`, `+++`, `===`, `///`, `$$$`} {
		source := `SIF DT_CELL_GET(@"` + content + `", 0, "value", 1)`
		if !RuntimeStatementEvaluatesSource(source) {
			t.Errorf("dynamic format treated as a static literal: %s", source)
		}
	}
}

func TestEvaluatedSourceRejectsMalformedInput(t *testing.T) {
	if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: "PRINTFORM plain", Fact: "VALUE"}); !result.Certified {
		t.Fatalf("valid formatted output rejected: %#v", result)
	}
	for _, source := range []string{`PRINTFORM \`, "PRINTFORM x\ny", "PRINTFORM \x00", `PRINTFORM {"unterminated}`, `IF STRFORM("unterminated)`} {
		if got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"}); got.Certified {
			t.Fatalf("malformed source certified: %q", source)
		}
	}
}

func TestEvaluatedSourceConditionalMalformed(t *testing.T) {
	for _, source := range []string{
		`PRINTFORM \@1?safe#unsafe`,
		`PRINTFORM \@1?safe\@`,
	} {
		if got := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "VALUE"}); got.Certified {
			t.Fatalf("malformed conditional certified: %q", source)
		}
	}
}

func FuzzEvaluatedSourceMalformed(f *testing.F) {
	for _, source := range []string{`@"{ABS(1)}"`, `STRFORM("{USER()}")`, `@"{%`, "\xff\\\""} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: "IF " + source, Fact: "VALUE"})
	})
}
