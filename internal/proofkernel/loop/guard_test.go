package loop

import (
	"math"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestGuardedSafeFormatChecksInterpolations(t *testing.T) {
	resolver := newForExecutionGateResolver(nil)
	for _, text := range []string{`PRINTFORM "%MUTATE_LOOP_COUNTER(LOCAL)%"`, `PRINTFORM %1,MUTATE_LOOP_COUNTER(LOCAL)%`, `PRINTS STRFORM("%MUTATE_LOOP_COUNTER(LOCAL)%")`} {
		roots, ok := guardedSafeRoots(syntax.NewArena(), text)
		if !ok || len(roots) == 0 {
			t.Fatalf("failed to extract fragments: %q", text)
		}
		if guardedSafeExpressionsHaveNoUserEffects(roots, resolver) {
			t.Fatalf("unverified interpolation accepted: %q", text)
		}
	}
	for _, text := range []string{`PRINTFORMS "%MUTATE_LOOP_COUNTER(LOCAL)%"`, "CALLTRAIN 1", "DOTRAIN 1", `PRINTFORM ***`, `PRINTFORM %@"{MUTATE_LOOP_COUNTER(LOCAL)}"%`} {
		if _, ok := guardedSafeRoots(syntax.NewArena(), text); ok {
			t.Fatalf("unsupported command accepted: %q", text)
		}
	}
}

func TestGuardedSafeTernaryKeepsSelectedIndexGuard(t *testing.T) {
	roots, ok := guardedSafeRoots(syntax.NewArena(), `L_T = (L_I == -1) ? TFLAG:PRIMARY_TARGET # ARRAY_VALUES:L_I`)
	if !ok {
		t.Fatal("ternary expression rejected")
	}
	access, ok := guardedSafeFindAccess(roots, "ARRAY_VALUES", 0)
	if !ok || len(access.guards) != 1 {
		t.Fatalf("access guards = %v/%t", access.guards, ok)
	}
	allowed, ok := guardedSafeGuardIntervals(access.guards[0].expression, "L_I", false, []Interval{{math.MinInt, math.MaxInt}}, newForExecutionGateResolver(nil))
	want := []Interval{{math.MinInt, -2}, {0, math.MaxInt}}
	if !ok || !guardedSafeSameIntervals(allowed, want) {
		t.Fatalf("allowed = %v/%t, want %v", allowed, ok, want)
	}
}

type guardFactMap map[string]expr.Fact

func (m guardFactMap) Lookup(name string) (expr.Fact, bool) { fact, ok := m[name]; return fact, ok }

func TestGuardedSafeSourceUsesLiteralHelper(t *testing.T) {
	const sourceText = `@MAIN
#DIM ITEM_VALUES,60
#DIM SPECIES
FOR LOCAL,1,61
IF ITEM_LABEL(LOCAL) != ""
SPECIES++
SETCOLOR 0xFFFFFF
IF ITEM_VALUES:LOCAL
PRINTFORM %ITEM_LABEL(LOCAL),18,LEFT%
ENDIF
ENDIF
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 32
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT`
	var lines []pksource.Line
	for index, text := range strings.Split(sourceText, "\n") {
		line := uint32(index + 1)
		lines = append(lines, pksource.Line{ID: uint64(line), Line: line, EndLine: line, Text: text, Active: true})
	}
	source := CompileSource("test.erb", lines)
	if !source.AttachContext(NewContext(pksource.CompileDeclarationSnapshot(gateSourceReader(lines), policy.DefaultNamePolicy()))) {
		t.Fatal("source catalog did not attach")
	}
	scope, ok := source.Bind(source.Digest(), 4, 8)
	if !ok {
		t.Fatal("source scope did not bind")
	}
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "LOCAL", Value: value.Interval(1, 60), Provenance: expr.MutableFactProvenance, Present: true, Auth: "for"}}, Root: 1, Facts: guardFactMap{"LOCAL": {Value: value.Interval(1, 60), Auth: "for"}}}
	declaration := "#DIM ITEM_VALUES,60"
	claim := RangeWitness{IndexSource: "LOCAL", Counter: "LOCAL", Start: constant(1), End: constant(61), Step: constant(1),
		Array:     pksource.ArrayDeclarationWitness{Source: declaration, File: "test.erb", Line: 2, Name: "ITEM_VALUES", Size: 60, Dimension: 1, Digest: sourceDigest(declaration)},
		Execution: &ExecutionWitness{Statement: "IF ITEM_VALUES:LOCAL"},
	}
	if !scope.CertifiesGuardedSafeIndex(index, claim) {
		t.Fatal("source-certified access was rejected")
	}
}

func TestGuardedSafeSourceUsesUniquePureFormattedHelper(t *testing.T) {
	texts := []string{
		"@MAIN", "@ITEM_LABEL_WRAPPED(ARG)", "#FUNCTIONS", `RETURNF @"%ITEM_LABEL(ARG)%"`,
		"@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1 TO 32", `RETURNF "item"`,
		"CASEELSE", `RETURNF ""`, "ENDSELECT",
	}
	lines := make([]pksource.Line, len(texts))
	for index, text := range texts {
		line := uint32(index + 1)
		lines[index] = pksource.Line{ID: uint64(index + 1), Line: line, EndLine: line, Text: text, Active: true}
	}
	source := CompileSource("test.erb", lines)
	if source == nil || !source.AttachContext(NewContext(pksource.CompileDeclarationSnapshot(gateSourceReader(lines), policy.DefaultNamePolicy()))) {
		t.Fatal("source catalog did not attach")
	}
	resolver := newForExecutionGateResolver(source)
	calls := &guardedSafeCallCache{source: source, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
	if !calls.allows("ITEM_LABEL_WRAPPED", 1, resolver) {
		t.Fatal("source-literal pure form helper was rejected")
	}
	for _, body := range []string{
		`RETURNF @"%ITEM_LABEL_WRAPPED(ARG)%"`,
		`RETURNF @"%SETVAR(""VALUE"", 1)%"`,
		`RETURNF @"%UNKNOWN(ARG)%"`,
	} {
		mutated := append([]pksource.Line(nil), lines...)
		mutated[3].Text = body
		candidate := CompileSource("test.erb", mutated)
		if candidate == nil || !candidate.AttachContext(NewContext(pksource.CompileDeclarationSnapshot(gateSourceReader(mutated), policy.DefaultNamePolicy()))) {
			t.Fatal("mutated source catalog did not attach")
		}
		candidateResolver := newForExecutionGateResolver(candidate)
		candidateCalls := &guardedSafeCallCache{source: candidate, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
		if candidateCalls.allows("ITEM_LABEL_WRAPPED", 1, candidateResolver) {
			t.Fatalf("unsafe pure form helper accepted: %s", body)
		}
	}
}

func TestGuardedSafeRejectsSIFStructuralSuccessorAndMalformedBlocks(t *testing.T) {
	tests := []RangeWitness{
		{Body: []string{"SIF UNKNOWN", `IF ITEM_LABEL(LOCAL) != ""`, "VALUES:LOCAL = 0", "ENDIF"}, Execution: &ExecutionWitness{
			BodyIndex: 2, Statement: "VALUES:LOCAL = 0", BodyLines: []ExecutionPhysicalLine{{1, 1}, {2, 2}, {3, 3}, {4, 4}},
		}},
		{Body: []string{"IF UNKNOWN", "VALUES:LOCAL = 0"}, Execution: &ExecutionWitness{
			BodyIndex: 1, Statement: "VALUES:LOCAL = 0", BodyLines: []ExecutionPhysicalLine{{1, 1}, {2, 2}},
		}},
	}
	for _, witness := range tests {
		if guardedSafeBlockStructure(witness) {
			t.Fatalf("malformed or SIF-skipped structural block was accepted: %+v", witness.Body)
		}
	}
}

func TestGuardedSafeCounterRequiresPrivateScalar(t *testing.T) {
	witness := RangeWitness{localScalars: map[string]bool{"LOCAL_COUNT": true}}
	for name, want := range map[string]bool{"LOCAL": true, "LOCAL_COUNT": true, "COUNT": false, "ARGS": false} {
		if got := guardedSafeCounterIsPrivate(witness, name); got != want {
			t.Errorf("private counter %s = %t, want %t", name, got, want)
		}
	}
}

func TestGuardedSafeBarriersCoverWholeLoopAndFunction(t *testing.T) {
	build := func(loopTail, after string) (Scope, RangeWitness) {
		lines := []string{
			"@MAIN", "#DIM USER_I", "#DIM VALUES,5", "FOR USER_I,1,4", "IF USER_I > 0", "SELECTCASE VALUES:USER_I",
			"CASE 0", "ENDSELECT", "ENDIF",
		}
		if loopTail != "" {
			lines = append(lines, loopTail)
		}
		lines = append(lines, "NEXT")
		if after != "" {
			lines = append(lines, after)
		}
		sourceLines := make([]pksource.Line, len(lines))
		var headerID, accessID uint64
		for index, text := range lines {
			id, number := uint64(index+1), uint32(index+1)
			sourceLines[index] = pksource.Line{ID: id, Line: number, EndLine: number, Text: text, Active: true}
			if text == "FOR USER_I,1,4" {
				headerID = id
			}
			if text == "SELECTCASE VALUES:USER_I" {
				accessID = id
			}
		}
		source := CompileSource("test.erb", sourceLines)
		if source == nil {
			t.Fatal("source compilation failed")
		}
		scope, ok := source.Bind(source.Digest(), headerID, accessID)
		if !ok {
			t.Fatal("loop access did not bind")
		}
		witness, ok := scope.rangeWitness(RangeWitness{
			Counter: "USER_I", Execution: &ExecutionWitness{Statement: "SELECTCASE VALUES:USER_I", AccessOrdinal: 0},
		})
		if !ok {
			t.Fatal("loop witness did not bind")
		}
		return scope, witness
	}

	scope, witness := build("GOTO EXIT_LOOP", "")
	if guardedSafeControlTransfers(scope, witness, nil, newForExecutionGateResolver(scope.source)) {
		t.Fatal("jump after target was not treated as a loop re-entry barrier")
	}
	scope, _ = build("", "REFBYNAME USER_I")
	if guardedSafeFunctionHasNoCounterAlias(scope, "USER_I") {
		t.Fatal("function with a by-name alias command was accepted")
	}
}
