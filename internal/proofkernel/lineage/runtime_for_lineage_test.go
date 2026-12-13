package lineage

import (
	"math"
	"strconv"
	"testing"
)

func forLineageLiteral(value int) ExprCertificate {
	return ExprCertificate{Nodes: []ExprNode{{}, {
		Kind: ExprInteger, Value: Constant(value), Provenance: LiteralProvenance,
	}}, Root: 1}
}

func TestForRangeRejectsOtherControlEvenWhenModeled(t *testing.T) {
	for _, source := range []string{"FOR J, 0, 2", "NEXT", "WHILE ARG", "WEND", "DO", "LOOP 1", "REPEAT 2", "REND", "GOTO LABEL", "RETURN", "SELECTCASE ARG", "TRYCALLLIST", "CALLFORM %ARGS%"} {
		if sourceForRangeBodyStatement(ForRangeLineageStatement{Source: source}, "I") {
			t.Fatalf("unsupported loop control accepted: %s", source)
		}
	}
}

func TestForCallActualEffectsCannotHideBehindPureCallee(t *testing.T) {
	token := preservationTokens(t)["safe"]
	for _, actual := range []string{`SETVAR("I", 100)`, `VARSETEX("I", 100)`, `UNKNOWN()`, `UNKNOWN:ARG`} {
		source := "CALL SAFE(" + actual + ")"
		args, ok := parseCallSiteActuals("(" + actual + ")")
		if !ok {
			t.Fatalf("fixture actual not parsed: %s", actual)
		}
		statement := ForRangeLineageStatement{Source: source, StaticCalls: []RuntimeFactCallPreserveWitness{{
			Site: CallSiteWitness{Source: source, Command: "CALL", Target: "SAFE", Actuals: args},
			Fact: "I", Token: token, Revision: token.SourceRevision(),
		}}}
		if sourceForRangeBodyPreservesFact(statement, "I", defaultNamePolicy()) {
			t.Fatalf("actual evaluation was skipped: %s", source)
		}
	}
}

func TestForColonAccessRequiresSourceDeclaration(t *testing.T) {
	statement := ForRangeLineageStatement{
		Source: "VALUE = UNKNOWN:I", Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}},
	}
	if sourceForRangeBodyPreservesFact(statement, "I", defaultNamePolicy()) {
		t.Fatal("unknown colon method treated as an array read")
	}
	statement.Source = "IF FLAG:I"
	if !sourceForRangeBodyPreservesFact(statement, "I", defaultNamePolicy()) {
		t.Fatal("independently known system array read rejected")
	}
}

func TestForCallActualEvaluationUsesIndependentSource(t *testing.T) {
	token := preservationTokens(t)["safe"]
	for _, actual := range []string{"(1)", ", 1 + 2", ", VALUE", ", ABS(1)"} {
		source := "CALL SAFE" + actual
		args, ok := parseCallSiteActuals(actual)
		if !ok {
			t.Fatal(actual)
		}
		call := RuntimeFactCallPreserveWitness{
			Site: CallSiteWitness{Source: source, Command: "CALL", Target: "SAFE", Actuals: args},
			Fact: "I", Token: token, Revision: token.SourceRevision(),
		}
		statement := ForRangeLineageStatement{Source: source, StaticCalls: []RuntimeFactCallPreserveWitness{call},
			Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: token, Revision: token.SourceRevision()}},
		}
		if !sourceForRangeBodyPreservesFact(statement, "I", defaultNamePolicy()) {
			t.Fatalf("safe actual rejected: %s", source)
		}
		statement.Calls = append(statement.Calls, statement.Calls[0])
		if sourceForRangeBodyPreservesFact(statement, "I", defaultNamePolicy()) {
			t.Fatal("unused call witness was accepted")
		}
	}
}

func TestForCallActualEvaluationRejectsMalformedSource(t *testing.T) {
	for _, source := range []string{"CALL", "CALL SAFE(", "CALL SAFE() trailing"} {
		if sourceForCallActualsPreserve(ForRangeLineageStatement{Source: source}, RuntimeFactCallPreserveWitness{}, "I", defaultNamePolicy()) {
			t.Fatalf("malformed call source accepted: %q", source)
		}
	}
}

func TestForRangeCertificateSignedStepsAndOverflow(t *testing.T) {
	negativeStep := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprInteger, Value: Constant(2), Provenance: LiteralProvenance},
		{Kind: ExprUnary, Symbol: "-", Left: 1}}, Root: 2}
	w := ForRangeLineageWitness{Header: "FOR I, 8, 0, -2", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(8), End: forLineageLiteral(0), Step: negativeStep, Value: Interval(2, 8),
		Body: []ForRangeLineageStatement{{Source: "IF I < 0"}, {Source: "ENDIF"}}}
	if !CertifiesForRangeLineage(w) {
		t.Fatal("negative constant step rejected")
	}
	w.Header = "FOR I, " + strconv.Itoa(math.MaxInt-1) + ", " + strconv.Itoa(math.MaxInt) + ", 2"
	w.Start, w.End, w.Step = forLineageLiteral(math.MaxInt-1), forLineageLiteral(math.MaxInt), forLineageLiteral(2)
	w.Value = Constant(math.MaxInt - 1)
	if CertifiesForRangeLineage(w) {
		t.Fatal("final increment overflow accepted")
	}
	if _, _, ok := sourceForLineageBounds(0, -1, math.MinInt); ok {
		t.Fatal("unrepresentable step magnitude accepted")
	}
	for _, pair := range [][2]int{{math.MaxInt, 2}, {-1, math.MinInt}, {math.MinInt, -1}} {
		if _, ok := sourceCheckedMul(pair[0], pair[1]); ok {
			t.Fatalf("multiplication overflow: %v", pair)
		}
	}
	if _, ok := sourceCheckedSub(math.MaxInt, -1); ok {
		t.Fatal("subtraction overflow accepted")
	}
	if _, ok := sourceCheckedAdd(math.MaxInt-1, 2); ok {
		t.Fatal("addition overflow accepted")
	}
	certificate := forLineageLiteral(0)
	certificate.Nodes = append(certificate.Nodes, ExprNode{Kind: ExprFact})
	if literalForBound("0", certificate) {
		t.Fatal("nonliteral fact smuggled into bound certificate")
	}
}

func TestForRangeBreakExitAddsStep(t *testing.T) {
	witness := ForRangeLineageWitness{
		Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: "BREAK"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 2,
		Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
		Body: []ForRangeLineageStatement{{Source: "BREAK"}},
	}
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 3, Constant(0)); ok {
		t.Fatal("unchanged BREAK value was accepted")
	}
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 3, Constant(1)); !ok {
		t.Fatal("first-iteration BREAK step was rejected")
	}
	witness.Body = []ForRangeLineageStatement{{Source: "IF I > 1"}, {Source: "BREAK"}, {Source: "ENDIF"}}
	witness.CFG.Nodes = []Node{{Source: "FOR I, 0, 4"}, {Source: "IF I > 1"}, {Source: "BREAK"}, {Source: "ENDIF"}, {Source: "NEXT"}}
	witness.NextNode, witness.UseNode = 4, 4
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(0)); ok {
		t.Fatal("conditional late BREAK accepted a forged first-iteration value")
	}
	witness.Body = []ForRangeLineageStatement{{Source: "IF I == 2"}, {Source: "BREAK"}, {Source: "ENDIF"}}
	witness.CFG.Nodes = []Node{{Source: "FOR I, 0, 4"}, {Source: "IF I == 2"}, {Source: "BREAK"}, {Source: "ENDIF"}, {Source: "NEXT"}}
	witness.NextNode, witness.UseNode = 4, 4
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(0)); ok {
		t.Fatal("guarded BREAK accepted the initial value")
	}
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(3)); !ok {
		t.Fatal("guarded BREAK step was rejected")
	}
	witness.Body = []ForRangeLineageStatement{{Source: "IF I != 2"}, {Source: "ELSE"}, {Source: "BREAK"}, {Source: "ENDIF"}}
	witness.CFG.Nodes = []Node{{Source: "FOR I, 0, 4"}, {Source: "IF I != 2"}, {Source: "ELSE"}, {Source: "BREAK"}, {Source: "ENDIF"}, {Source: "NEXT"}}
	witness.NextNode, witness.UseNode = 5, 5
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 6, Constant(3)); !ok {
		t.Fatal("ELSE guarded BREAK step was rejected")
	}
	witness.Body = []ForRangeLineageStatement{{Source: "IF I == 99"}, {Source: "BREAK"}, {Source: "ENDIF"}}
	witness.CFG.Nodes = []Node{{Source: "FOR I, 0, 4"}, {Source: "IF I == 99"}, {Source: "BREAK"}, {Source: "ENDIF"}, {Source: "NEXT"}}
	witness.NextNode, witness.UseNode = 4, 4
	if !sourceBoundForRange(witness) {
		t.Fatal("outside-range BREAK fixture was not source-bound")
	}
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(99)); ok {
		t.Fatal("guarded BREAK accepted a value outside the certified range")
	}
	witness.Header = "FOR I, 0, 4, 2"
	witness.Body = []ForRangeLineageStatement{{Source: "IF I == 1"}, {Source: "BREAK"}, {Source: "ENDIF"}}
	witness.CFG.Nodes = []Node{{Source: "FOR I, 0, 4, 2"}, {Source: "IF I == 1"}, {Source: "BREAK"}, {Source: "ENDIF"}, {Source: "NEXT"}}
	witness.NextNode, witness.UseNode = 4, 4
	witness.Step, witness.Value = forLineageLiteral(2), Interval(0, 2)
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(2)); ok {
		t.Fatal("guarded BREAK accepted its source value")
	}
	witness.Body[0].Source = "IF I == 2"
	witness.CFG.Nodes[1].Source = "IF I == 2"
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 5, Constant(4)); !ok {
		t.Fatal("guarded BREAK rejected its incremented step value")
	}
}

func TestForRangeBreakExitSignedStep(t *testing.T) {
	witness := ForRangeLineageWitness{
		Header: "FOR I, 8, 0, -2", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 8, 0, -2"}, {Source: "BREAK"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 2,
		Start: forLineageLiteral(8), End: forLineageLiteral(0), Step: forLineageLiteral(-2), Value: Interval(2, 8),
		Body: []ForRangeLineageStatement{{Source: "BREAK"}},
	}
	witness.Step = ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprInteger, Value: Constant(2), Provenance: LiteralProvenance}, {Kind: ExprUnary, Symbol: "-", Left: 1}}, Root: 2}
	if value, ok := ForRangeBreakExitValue(witness); !ok || value != Constant(6) {
		t.Fatalf("negative BREAK step = %#v, %v", value, ok)
	}
	if _, ok := TraceForRangeBreakExitLineage(witness, 0, 3, Constant(6)); !ok {
		t.Fatal("negative BREAK step was not authenticated")
	}
}

func TestCertifiesForRangeLineage(t *testing.T) {
	body := func(values ...string) []ForRangeLineageStatement {
		out := make([]ForRangeLineageStatement, len(values))
		for i, value := range values {
			out[i] = ForRangeLineageStatement{Source: value}
		}
		return out
	}
	witness := ForRangeLineageWitness{
		Header: "FOR I, 0, 10", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(0), End: forLineageLiteral(10), Step: forLineageLiteral(1),
		Value: Interval(0, 9), Body: body("PRINTL live", "IF I < 0", "ENDIF"),
	}
	if !CertifiesForRangeLineage(witness) {
		t.Fatal("literal FOR range was rejected")
	}
	for name, mutate := range map[string]func(*ForRangeLineageWitness){
		"wrong counter":     func(w *ForRangeLineageWitness) { w.Counter = "J" },
		"wrong next":        func(w *ForRangeLineageWitness) { w.Next = "REND" },
		"dynamic bound":     func(w *ForRangeLineageWitness) { w.Header = "FOR I, START, 10" },
		"zero step":         func(w *ForRangeLineageWitness) { w.Header = "FOR I, 0, 10, 0"; w.Step = forLineageLiteral(0) },
		"counter write":     func(w *ForRangeLineageWitness) { w.Body = body("I += 1") },
		"unknown call":      func(w *ForRangeLineageWitness) { w.Body = body("VALUE = CALL()") },
		"command call":      func(w *ForRangeLineageWitness) { w.Body = body("VALUE = SETVAR I, 1") },
		"hidden colon call": func(w *ForRangeLineageWitness) { w.Body = body("IF USER:0") },
		"alternate entry":   func(w *ForRangeLineageWitness) { w.Body = body("$ENTRY") },
		"REF alias": func(w *ForRangeLineageWitness) {
			w.Body = []ForRangeLineageStatement{{Source: "ALIAS = 1", Declarations: []MutationDeclaration{{Name: "ALIAS", Source: "#DIM REF ALIAS"}}}}
		},
		"wrong value": func(w *ForRangeLineageWitness) { w.Value = Interval(0, 10) },
	} {
		changed := witness
		mutate(&changed)
		if CertifiesForRangeLineage(changed) {
			t.Fatalf("mutated %s witness was accepted", name)
		}
	}
}

func TestCertifiesForRangeLineageAllowsStructuredPreservingBody(t *testing.T) {
	token := preservationTokens(t)["safe"]
	witness := ForRangeLineageWitness{
		Header: "FOR I, 0, 10", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(0), End: forLineageLiteral(10), Step: forLineageLiteral(1), Value: Interval(0, 9),
		Body: []ForRangeLineageStatement{
			{Source: "IF I < 0"},
			{Source: "TABLE:1 = 2", Declarations: []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 3"}}},
			{Source: "CONTINUE"},
			{Source: "ELSE"},
			{Source: "VALUE = SAFE()", Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}, Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: token, Revision: token.SourceRevision()}}},
			{Source: "ENDIF"},
			{Source: "BREAK"},
		},
	}
	if !CertifiesForRangeLineage(witness) {
		t.Fatal("preserving structured FOR body was rejected")
	}
}

func TestCertifiesForRangeLineageAllowsCertifiedStaticCall(t *testing.T) {
	token := preservationTokens(t)["safe"]
	witness := ForRangeLineageWitness{
		Header: "FOR I, 0, 10", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(0), End: forLineageLiteral(10), Step: forLineageLiteral(1), Value: Interval(0, 9),
		Body: []ForRangeLineageStatement{{Source: "CALL SAFE", StaticCalls: []RuntimeFactCallPreserveWitness{{
			Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE"},
			Fact: "I", Token: token, Revision: token.SourceRevision(),
		}}}},
	}
	if !CertifiesForRangeLineage(witness) {
		t.Fatal("certified static call was rejected")
	}
	for name, mutate := range map[string]func(*ForRangeLineageWitness){
		"source mismatch": func(w *ForRangeLineageWitness) {
			w.Body[0].StaticCalls[0].Site.Source = "CALL OTHER"
		},
		"fact mismatch": func(w *ForRangeLineageWitness) {
			w.Body[0].StaticCalls[0].Fact = "OTHER"
		},
		"non-call source": func(w *ForRangeLineageWitness) {
			w.Body[0].Source = "IF VALUE"
		},
		"overlapping target": func(w *ForRangeLineageWitness) {
			w.Body[0].Source = "CALL WRITE"
			w.Body[0].StaticCalls[0].Site.Source = "CALL WRITE"
			w.Body[0].StaticCalls[0].Site.Target = "WRITE"
		},
	} {
		changed := witness
		changed.Body = append([]ForRangeLineageStatement(nil), witness.Body...)
		changed.Body[0].StaticCalls = append([]RuntimeFactCallPreserveWitness(nil), witness.Body[0].StaticCalls...)
		mutate(&changed)
		if CertifiesForRangeLineage(changed) {
			t.Fatalf("forged static call %q was accepted", name)
		}
	}
}

func TestCertifiesForRangeLineageRejectsUncertifiedCallAndOverlappingElement(t *testing.T) {
	base := ForRangeLineageWitness{
		Header: "FOR I, 0, 10", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(0), End: forLineageLiteral(10), Step: forLineageLiteral(1), Value: Interval(0, 9),
		Body: []ForRangeLineageStatement{{Source: "VALUE = UNKNOWN()", Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}}},
	}
	if CertifiesForRangeLineage(base) {
		t.Fatal("uncertified call was accepted")
	}
	base.Body[0] = ForRangeLineageStatement{Source: "I:1 = 2", Declarations: []MutationDeclaration{{Name: "I", Source: "#DIM I, 2"}}}
	if CertifiesForRangeLineage(base) {
		t.Fatal("counter element write was accepted")
	}
}

func TestSourceForLineageBoundsRejectsArithmeticOverflow(t *testing.T) {
	if _, _, ok := sourceForLineageBounds(math.MinInt, math.MaxInt, 1); ok {
		t.Fatal("overflowing FOR bounds were accepted")
	}
}

func TestForRangeTraceSourceBinding(t *testing.T) {
	w := ForRangeLineageWitness{
		Header: "FOR I, 0, 10", Next: "NEXT", Counter: "I",
		Start: forLineageLiteral(0), End: forLineageLiteral(10), Step: forLineageLiteral(1),
		Value: Interval(0, 9), Body: []ForRangeLineageStatement{{Source: "PRINTL live"}},
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 10"}, {Source: "PRINTL live"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 1,
	}
	if _, ok := TraceForRangeLineage(w, 0); !ok {
		t.Fatal("source-bound range rejected")
	}
	for name, mutate := range map[string]func(*ForRangeLineageWitness){
		"omitted source": func(w *ForRangeLineageWitness) { w.CFG.Nodes = nil },
		"outside use":    func(w *ForRangeLineageWitness) { w.UseNode = 3 },
		"wrong header":   func(w *ForRangeLineageWitness) { w.HeaderNode = -1 },
		"hidden write":   func(w *ForRangeLineageWitness) { w.CFG.Nodes[1].Source = "I = -1" },
		"skipped header": func(w *ForRangeLineageWitness) {
			w.CFG.Nodes = append([]Node{{Source: "SIF ARG"}}, w.CFG.Nodes...)
			w.HeaderNode, w.NextNode, w.UseNode = 1, 3, 2
		},
	} {
		changed := w
		changed.CFG.Nodes = append([]Node(nil), w.CFG.Nodes...)
		mutate(&changed)
		if _, ok := TraceForRangeLineage(changed, changed.HeaderNode); ok {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestForRangeBoundsConcreteParity(t *testing.T) {
	for start := -8; start <= 8; start++ {
		for end := -8; end <= 8; end++ {
			for step := -4; step <= 4; step++ {
				low, high, ok := sourceForLineageBounds(start, end, step)
				if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
					if ok {
						t.Fatal("empty range accepted")
					}
					continue
				}
				if !ok {
					t.Fatal("bounded range rejected")
				}
				min, max := start, start
				for value := start; step > 0 && value < end || step < 0 && value > end; value += step {
					if value < min {
						min = value
					}
					if value > max {
						max = value
					}
				}
				if low != min || high != max {
					t.Fatalf("%d,%d,%d: [%d,%d] != [%d,%d]", start, end, step, low, high, min, max)
				}
			}
		}
	}
}

func TestCertifiesForRangeLineageAllowsDistinctNestedLiteralRange(t *testing.T) {
	inner := &ForRangeLineageWitness{
		Header: "FOR J, 0, 3", Next: "NEXT", Counter: "J",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR J, 0, 3"}, {Source: "PRINTL live"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2),
		Body: []ForRangeLineageStatement{{Source: "PRINTL live"}}, ProtectedCounters: []string{"I"},
	}
	outer := ForRangeLineageWitness{
		Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: "FOR J, 0, 3"}, {Source: "PRINTL live"}, {Source: "NEXT"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 4, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
		Body: []ForRangeLineageStatement{
			{Source: "FOR J, 0, 3", Nested: inner},
			{Source: "PRINTL live"},
			{Source: "NEXT"},
		},
	}
	if !CertifiesForRangeLineage(outer) {
		t.Fatal("distinct nested literal FOR was rejected")
	}
}

func TestCertifiesForRangeLineageRejectsNestedCounterAliasAndWrites(t *testing.T) {
	base := func(counter, source string) ForRangeLineageWitness {
		inner := &ForRangeLineageWitness{
			Header: "FOR " + counter + ", 0, 3", Next: "NEXT", Counter: counter,
			CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR " + counter + ", 0, 3"}, {Source: source}, {Source: "NEXT"}}},
			HeaderNode: 0, NextNode: 2, UseNode: 1,
			Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2),
			Body: []ForRangeLineageStatement{{Source: source}}, ProtectedCounters: []string{"I"},
		}
		return ForRangeLineageWitness{
			Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
			CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: inner.Header}, {Source: source}, {Source: "NEXT"}, {Source: "NEXT"}}},
			HeaderNode: 0, NextNode: 4, UseNode: 1,
			Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
			Body: []ForRangeLineageStatement{{Source: inner.Header, Nested: inner}, {Source: source}, {Source: "NEXT"}},
		}
	}
	if CertifiesForRangeLineage(base("I", "PRINTL live")) {
		t.Fatal("nested reuse of outer counter was accepted")
	}
	if CertifiesForRangeLineage(base("J", "I = 1")) {
		t.Fatal("nested write of outer counter was accepted")
	}
}

func TestCertifiesForRangeLineageBindsNestedSourceAndCalleeFootprint(t *testing.T) {
	token := preservationTokens(t)["ref"]
	actuals, ok := parseCallSiteActuals("(I)")
	if !ok {
		t.Fatal("REF actual fixture did not parse")
	}
	callSource := "CALL REF(I)"
	call := RuntimeFactCallPreserveWitness{
		Site: CallSiteWitness{Source: callSource, Command: "CALL", Target: "REF", Actuals: actuals},
		Fact: "I", Token: token, Revision: token.SourceRevision(),
	}
	inner := &ForRangeLineageWitness{
		Header: "FOR J, 0, 3", Next: "NEXT", Counter: "J",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR J, 0, 3"}, {Source: callSource}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2),
		Body: []ForRangeLineageStatement{{Source: callSource, Calls: []RuntimeExpressionCallPreservationWitness{{Target: "REF", Token: token, Revision: token.SourceRevision()}}, StaticCalls: []RuntimeFactCallPreserveWitness{call}}},
	}
	outer := ForRangeLineageWitness{
		Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: inner.Header}, {Source: callSource}, {Source: "NEXT"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 4, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
		Body: []ForRangeLineageStatement{{Source: inner.Header, Nested: inner}, {Source: callSource, StaticCalls: []RuntimeFactCallPreserveWitness{call}}, {Source: "NEXT"}},
	}
	if CertifiesForRangeLineage(outer) {
		t.Fatal("REF actual exposing the protected outer counter was accepted")
	}

	inner.Body = []ForRangeLineageStatement{{Source: "PRINTL live"}}
	inner.CFG.Nodes[1].Source = "PRINTL live"
	outer.Body[1] = ForRangeLineageStatement{Source: "PRINTL live"}
	outer.CFG.Nodes[2].Source = "PRINTL live"
	if !CertifiesForRangeLineage(outer) {
		t.Fatal("valid nested range baseline was rejected")
	}
	inner.ProtectedCounters = []string{"I"}
	if !CertifiesForRangeLineage(outer) {
		t.Fatal("matching protected counter baseline was rejected")
	}
	inner.Body[0].Source = "PRINTL forged"
	if CertifiesForRangeLineage(outer) {
		t.Fatal("nested body source mismatch was accepted")
	}
	inner.Body[0].Source = "PRINTL live"
	inner.Header = "FOR J, 0, 4"
	if CertifiesForRangeLineage(outer) {
		t.Fatal("nested bound mismatch was accepted")
	}
	inner.Header = "FOR J, 0, 3"
	inner.Body = append(inner.Body, ForRangeLineageStatement{Source: "PRINTL extra"})
	if CertifiesForRangeLineage(outer) {
		t.Fatal("nested body length mismatch was accepted")
	}
}

func TestCertifiesForRangeLineageDerivesProtectedCounters(t *testing.T) {
	inner := &ForRangeLineageWitness{
		Header: "FOR I, 0, 3", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 3"}, {Source: "PRINTL live"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2),
		Body: []ForRangeLineageStatement{{Source: "PRINTL live"}},
	}
	outer := ForRangeLineageWitness{
		Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: inner.Header}, {Source: "PRINTL live"}, {Source: "NEXT"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 4, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
		Body: []ForRangeLineageStatement{{Source: inner.Header, Nested: inner}, {Source: "PRINTL live"}, {Source: "NEXT"}},
	}
	if CertifiesForRangeLineage(outer) {
		t.Fatal("nested counter protection was accepted from caller metadata")
	}
}

func TestCertifiesForRangeLineageRejectsNestedDynamicOrAlternateEntry(t *testing.T) {
	inner := &ForRangeLineageWitness{
		Header: "FOR J, START, 3", Next: "NEXT", Counter: "J",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR J, START, 3"}, {Source: "PRINTL live"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 2, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2),
		Body: []ForRangeLineageStatement{{Source: "PRINTL live"}}, ProtectedCounters: []string{"I"},
	}
	outer := ForRangeLineageWitness{
		Header: "FOR I, 0, 4", Next: "NEXT", Counter: "I",
		CFG:        CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 4"}, {Source: inner.Header}, {Source: "PRINTL live"}, {Source: "NEXT"}, {Source: "NEXT"}}},
		HeaderNode: 0, NextNode: 4, UseNode: 1,
		Start: forLineageLiteral(0), End: forLineageLiteral(4), Step: forLineageLiteral(1), Value: Interval(0, 3),
		Body: []ForRangeLineageStatement{{Source: inner.Header, Nested: inner}, {Source: "PRINTL live"}, {Source: "NEXT"}},
	}
	if CertifiesForRangeLineage(outer) {
		t.Fatal("dynamic nested range was accepted")
	}
	inner.Header = "FOR J, 0, 3"
	inner.CFG.Nodes[0].Source = inner.Header
	outer.CFG.Nodes[1].Source = inner.Header
	outer.Body[0].Source = inner.Header
	if !CertifiesForRangeLineage(outer) {
		t.Fatal("matching nested range baseline was rejected")
	}
	inner.CFG.Nodes = []Node{{Source: "GOTO INNER"}, {Source: inner.Header}, {Source: "$INNER"}, {Source: "PRINTL live"}, {Source: "NEXT"}}
	inner.HeaderNode, inner.NextNode, inner.UseNode = 1, 4, 3
	inner.Body = []ForRangeLineageStatement{{Source: "$INNER"}, {Source: "PRINTL live"}}
	if sourceBoundForRange(*inner) || CertifiesForRangeLineage(*inner) {
		t.Fatal("nested alternate entry was accepted")
	}
}

func TestForRangeLineageValueRejectsNonLiteralBounds(t *testing.T) {
	if _, ok := ForRangeLineageValue(forLineageLiteral(0), ExprCertificate{}, forLineageLiteral(1)); ok {
		t.Fatal("invalid nested bound was evaluated")
	}
}
