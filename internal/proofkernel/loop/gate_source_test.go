package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type gateSourceReader []source.Line

func (r gateSourceReader) FileCount() int                { return 1 }
func (r gateSourceReader) FileIdentity(int) string       { return "test.erb" }
func (r gateSourceReader) FileLineCount(int) int         { return len(r) }
func (r gateSourceReader) FileLine(_, i int) source.Line { return r[i] }

func TestGateSourceSnapshot(t *testing.T) {
	texts := []string{"@F(ARG)", "#FUNCTION", "IF ARG < 2", "RETURNF -1", "ELSE", "RETURNF 3", "ENDIF"}
	lines := make(gateSourceReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	catalog := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	snap, ok := catalog.InspectFunctionSnapshot("F")
	if !ok {
		t.Fatal("snapshot unavailable")
	}
	gate := AuthenticateReturnRegions(snap)
	if !gate.Valid() || !gate.ValidForSnapshot(snap) {
		t.Fatal("gate rejected source")
	}
	for n, want := range map[int]int{-10: -1, 2: 3} {
		got, ok := gate.Evaluate(value.Constant(n))
		if !ok || got != value.Constant(want) {
			t.Fatal(n, got, ok)
		}
	}
}

func TestGateStandaloneHeader(t *testing.T) {
	for _, header := range []source.Line{{ID: 1, Text: "@F(ARG)", Active: true, Ambiguous: true}, {ID: 1, Text: "@F(ARG)", Active: true, ConditionalDepth: 1}, {Text: "@F(ARG)", Active: true}} {
		lines := []source.Line{header, {ID: 2, Text: "#FUNCTION", Active: true}, {ID: 3, Text: "IF ARG", Active: true}, {ID: 4, Text: "RETURNF 1", Active: true}, {ID: 5, Text: "ELSE", Active: true}, {ID: 6, Text: "RETURNF 0", Active: true}, {ID: 7, Text: "ENDIF", Active: true}}
		snap, ok := source.InspectFileFunctionSnapshot("test.erb", lines, "F", policy.DefaultNamePolicy())
		if !ok {
			t.Fatal("missing snapshot", header)
		}
		gate := AuthenticateReturnRegions(snap)
		if !gate.Valid() || !gate.ValidForSnapshot(snap) {
			t.Fatal("standalone gate rejected", header)
		}
		id := ReturnRegionIdentity{File: "test.erb", Snapshot: snap.Digest(), Name: "F", Statement: header.ID}
		if gate.ValidForIdentity(id) != (header.ID != 0) {
			t.Fatal("identity mismatch", header)
		}
	}
}

func returnRegionGateFixture(texts ...string) ReturnRegionsGate {
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	snap, ok := source.InspectFileFunctionSnapshot("game", lines, "F", policy.DefaultNamePolicy())
	if !ok {
		return ReturnRegionsGate{}
	}
	return AuthenticateReturnRegions(snap)
}

func TestGateSignedLiteralsAndFormalStorage(t *testing.T) {
	for _, modifier := range []string{"", "DYNAMIC ", "STATIC ", "STATıC ", "DYNAMıC "} {
		gate := returnRegionGateFixture("@F(USER_N)", "#FUNCTION", "#DIM "+modifier+"USER_N", "IF USER_N < 0", "RETURNF -1", "ELSE", "RETURNF +1", "ENDIF")
		for n, want := range map[int]int{-2: -1, 0: 1} {
			got, ok := gate.Evaluate(value.Constant(n))
			if !ok || got != value.Constant(want) {
				t.Fatalf("%s: %d => %v/%v", modifier, n, got, ok)
			}
		}
	}
	for _, literal := range []string{"--1", "-ARG", "1 + 2"} {
		if _, ok := returnRegionLiteral(literal); ok {
			t.Fatalf("nonliteral %q accepted", literal)
		}
	}
}

func TestGateSelectCaseLiteralRanges(t *testing.T) {
	gate := returnRegionGateFixture("@F(ARG)", "#FUNCTION", "SELECTCASE ARG", "CASE 1, 3 TO 4", "RETURNF 10", "CASE 7", "RETURNF 20", "CASEELSE", "RETURNF 30", "ENDSELECT")
	if !gate.Valid() || len(gate.Regions()) != 7 {
		t.Fatal("invalid regions", gate.Regions())
	}
	for n, want := range map[int]int{1: 10, 3: 10, 4: 10, 7: 20, 0: 30, 8: 30} {
		got, ok := gate.Evaluate(value.Constant(n))
		if !ok || got != value.Constant(want) {
			t.Fatalf("%d => %v/%v", n, got, ok)
		}
	}
}

func TestGateRejectsUnsafeBodies(t *testing.T) {
	cases := [][]string{
		{"IF ARG == 0", "RETURNF 1", "ENDIF"},
		{"SELECTCASE ARG", "CASE 1 TO 3", "RETURNF 1", "CASE 3 TO 4", "RETURNF 2", "CASEELSE", "RETURNF 0", "ENDSELECT"},
		{"IF ARG", "RETURNF 1", "ELSE", "RETURNF \"x\"", "ENDIF"},
		{"IF ARG", "ARG = 1", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"IF CHECK(ARG)", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM REF ARG, 0", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM GLOBAL USER_GLOBAL", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM CONST ARG = 1", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM OTHER", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM ARG", "#DIM ARG", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
		{"#DIM ARG:0", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF"},
	}
	for _, body := range cases {
		texts := append([]string{"@F(ARG)", "#FUNCTION"}, body...)
		if returnRegionGateFixture(texts...).Valid() {
			t.Fatalf("unsafe body accepted: %q", body)
		}
	}
}

func TestGateRequiresCompleteSourceFunction(t *testing.T) {
	texts := []string{"@F(USER_ARG)", "; complete source", "#DIM USER_ARG", "#FUNCTIONS", "SELECTCASE USER_ARG", "CASE 1 TO 32", "RETURNF \"fish\"", "CASEELSE", "RETURNF \"\"", "ENDSELECT", "@OTHER"}
	gate := returnRegionGateFixture(texts...)
	if !gate.Valid() {
		t.Fatal("complete function rejected")
	}
	if got, ok := gate.Evaluate(value.Constant(1)); !ok || got != value.String("fish") {
		t.Fatal(got, ok)
	}
	if got, ok := gate.Evaluate(value.Constant(33)); !ok || got != value.String("") {
		t.Fatal(got, ok)
	}
	withoutDirective := append(append([]string(nil), texts[:3]...), texts[4:]...)
	if returnRegionGateFixture(withoutDirective...).Valid() {
		t.Fatal("missing directive accepted")
	}
	extraBody := append(append([]string(nil), texts[:10]...), "PRINT 1", "@OTHER")
	if returnRegionGateFixture(extraBody...).Valid() {
		t.Fatal("partial body accepted")
	}
}

func TestGateRejectsSourceSignatureMismatches(t *testing.T) {
	body := []string{"IF ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}
	for _, header := range []string{"@F(ARG = 2)", "@F(ARG, ARG)", "@F(REF ARG)", "@F(ARGS)"} {
		texts := append([]string{header, "#FUNCTION"}, body...)
		if returnRegionGateFixture(texts...).Valid() {
			t.Fatalf("signature %q accepted", header)
		}
	}
	if returnRegionGateFixture("@F(ARG)", "#FUNCTIONS", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF").Valid() {
		t.Fatal("numeric literal accepted for string return")
	}
}
