package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestEvalConstConditionStrings(t *testing.T) {
	for source, want := range map[string]int{
		`"a" == "a"`: 1, `"a" + "b" != "ab"`: 0, `TOSTR(2) == "2"`: 1, `TOINT("2.9") == 2`: 1,
		`STRCOUNT("aaa", "a")`: 3, `0 && RESULTS == "none"`: 0, `STRLENS("abc") == 3`: 1,
		`CHARATU("abc", 1) == "b"`: 1, `SUBSTRING("abc", 1, 2) == "bc"`: 1, `SQRT(81) == 9`: 1,
		`POWER(2, 10) == 1024`: 1, `COLOR_FROMRGB(255, 128, 0) == 0xFF8000`: 1,
		`TOUPPER("aZ9") == "AZ9"`: 1, `TOLOWER("Az9") == "az9"`: 1, `CONVERT(255, 16) == "ff"`: 1,
		`UNICODE(65) == "A"`: 1, `STRLENSU("😀é") == 3`: 1, `STRFINDU("abcd", "d") == 3`: 1,
		`SUBSTRINGU("a😀é", 1, 2) == "😀"`: 1, `ENCODETOUNI("😀") == 0x1F600`: 1,
		`ISNUMERIC("-12.9")`: 1, `ISNUMERIC("12x")`: 0, `GROUPMATCH("a", "b", "a", "a") == 2`: 1,
		`NOSAMES(1, 2, 3)`: 1, `ALLSAMES("a", "a", "a")`: 1, `HTML_ESCAPE("<&>") == "&lt;&amp;&gt;"`: 1,
		`HTML_TOPLAINTEXT("plain") == "plain"`: 1, `UNICODEBYTE("😀") == 0x1F600`: 1,
		`STRFORM("plain text") == "plain text"`: 1, `ESCAPE("abc_123") == "abc_123"`: 1,
		`GETKEY(-1)`: 0, `GETKEYTRIGGERED(256)`: 0, `GETKEY(0) >= 0 && GETKEY(0) <= 1`: 1,
		`GCREATE(0, 1, 1) < 0`: 0, `GCREATE(0, 1, 1) <= 1`: 1,
	} {
		assertEvalConstCondition(t, source, want)
	}
	for _, source := range []string{`RESULTS == "a"`, `"a" + RESULTS == "a"`, `"a"`, `STRFINDU("a😀é", "é") == 3`} {
		if got, ok := evalConstCondition(source, nil); ok {
			t.Fatalf("%q: unexpectedly evaluated to %d", source, got)
		}
	}
	for _, source := range []string{`FLOWINPUT(0)`, `FLOWINPUTS(0)`, `BITMAP_CACHE_ENABLE(1)`, `HOTKEY_STATE_INIT(4)`, `HOTKEY_STATE(1, 1)`, `OUTPUTLOG()`, `ISDEFINED("MISSING") <= 1`, `EXISTFUNCTION("MISSING") <= 3`, `EXISTMETH("MISSING") <= 3`, `EXISTVAR("MISSING") <= 31`, `MAP_EXIST("MISSING") <= 1`} {
		if got, ok := evalConstCondition(source, nil); ok {
			t.Fatalf("%q: unexpectedly evaluated to %d", source, got)
		}
	}
	assertEvalConstCondition(t, `TIME:0 >= 600 || TIME:0 <= 960`, 1)
	for source, want := range map[string]int{
		`X < 0 || X >= 0`: 1, `X > 2 && X < 1`: 0, `600 <= TIME:0 || 960 >= TIME:0`: 1,
		`X >= (-9223372036854775807 - 1) || X < 10`: 1, `X < (-9223372036854775807 - 1) && X > 10`: 0,
		`X < (-9223372036854775807 - 1) || X >= (-9223372036854775807 - 1)`: 1,
		`DAY:2 == 1 && DAY:3 <= 3 && DAY:2 == 4 && DAY:3 >= 29`:             0, `MAIN_MAP == 0 && MAIN_MAP == 2`: 0,
		`X != 1 && X == 1`: 0, `X >= 1 && X <= 2 && X != 1 && X != 2`: 0,
		`X == 1 || X != 1`: 1, `X < 1 || X == 1 || X > 1`: 1,
	} {
		assertEvalConstCondition(t, source, want)
	}
	for _, source := range []string{`TIME:0 >= 1200 || TIME:0 < 360`, `X > 3 || X < 0`, `X >= 0 || Y < 0`, `RAND:8 >= 0 || RAND:8 < 8`, `F() >= 0 || F() < 10`, `A:I >= 0 || A:I < 10`} {
		if got, ok := evalConstCondition(source, nil); ok {
			t.Fatalf("%q: unexpectedly evaluated to %d", source, got)
		}
	}
}

func assertEvalConstCondition(t *testing.T, source string, want int) {
	t.Helper()
	got, ok := evalConstCondition(source, nil)
	if !ok || got != want {
		t.Fatalf("%q: got %d, %v; want %d", source, got, ok, want)
	}
}

func privateComparisonExpression(logical, leftOp, rightOp string, leftBound, rightBound int) (*flowir.Arena, model.ExprID) {
	a := flowir.NewExprArena()
	makeCmp := func(op string, bound int) model.ExprID {
		x := a.Add(model.ExprNode{Kind: model.ExprName, Data: uint64(a.InternSymbol("X"))})
		n := a.Add(model.ExprNode{Kind: model.ExprInteger, Data: uint64(bound)})
		return a.Add(model.ExprNode{Kind: model.ExprBinary, Data: uint64(a.InternSymbol(op)), Left: x, Right: n})
	}
	return a, a.Add(model.ExprNode{Kind: model.ExprBinary, Data: uint64(a.InternSymbol(logical)), Left: makeCmp(leftOp, leftBound), Right: makeCmp(rightOp, rightBound)})
}

func privateProofBoundaryValues(leftBound, rightBound int) []int {
	values := []int{flowir.IntMin(), flowir.IntMax(), leftBound, rightBound}
	for _, bound := range []int{leftBound, rightBound} {
		if bound > flowir.IntMin() {
			values = append(values, bound-1)
		}
		if bound < flowir.IntMax() {
			values = append(values, bound+1)
		}
	}
	return values
}

func TestComplementaryRangeProofSoundness(t *testing.T) {
	ops := []string{"<", "<=", ">", ">="}
	bounds := []int{flowir.IntMin(), -2, 0, 2, flowir.IntMax()}
	for _, logical := range []string{"||", "&&"} {
		for _, leftOp := range ops {
			for _, rightOp := range ops {
				for _, leftBound := range bounds {
					for _, rightBound := range bounds {
						arena, id := privateComparisonExpression(logical, leftOp, rightOp, leftBound, rightBound)
						want, proven := complementaryRangeConditionID(arena, id, nil)
						if !proven {
							continue
						}
						for _, value := range privateProofBoundaryValues(leftBound, rightBound) {
							got, ok := flowir.EvalConstID(arena, id, map[string]int{"X": value})
							if !ok || got != want {
								t.Fatalf("proof mismatch at %d", value)
							}
						}
					}
				}
			}
		}
	}
}

type privateComparisonProofCase struct {
	logical, leftOp, rightOp    string
	leftBound, rightBound, want int
}

func assertPrivateComparisonGroupProof(t *testing.T, tc privateComparisonProofCase) {
	t.Helper()
	arena, id := privateComparisonExpression(tc.logical, tc.leftOp, tc.rightOp, tc.leftBound, tc.rightBound)
	if !comparisonGroupID(arena, id, nil, tc.logical, tc.logical == "||") {
		return
	}
	for _, value := range privateProofBoundaryValues(tc.leftBound, tc.rightBound) {
		got, ok := flowir.EvalConstID(arena, id, map[string]int{"X": value})
		if !ok || got != tc.want {
			t.Fatalf("comparison proof mismatch at %d", value)
		}
	}
}

func TestContradictoryComparisonProofSoundness(t *testing.T) {
	ops := []string{"<", "<=", ">", ">=", "==", "!="}
	bounds := []int{flowir.IntMin(), -2, 0, 2, flowir.IntMax()}
	for _, leftOp := range ops {
		for _, rightOp := range ops {
			for _, leftBound := range bounds {
				for _, rightBound := range bounds {
					assertPrivateComparisonGroupProof(t, privateComparisonProofCase{"&&", leftOp, rightOp, leftBound, rightBound, 0})
				}
			}
		}
	}
}

func TestTautologicalComparisonProofSoundness(t *testing.T) {
	ops := []string{"<", "<=", ">", ">=", "==", "!="}
	bounds := []int{flowir.IntMin(), -2, 0, 2, flowir.IntMax()}
	for _, leftOp := range ops {
		for _, rightOp := range ops {
			for _, leftBound := range bounds {
				for _, rightBound := range bounds {
					assertPrivateComparisonGroupProof(t, privateComparisonProofCase{"||", leftOp, rightOp, leftBound, rightBound, 1})
				}
			}
		}
	}
}

func TestFormattedExpressionCallExtraction(t *testing.T) {
	st := flowir.ParseStatement(`PRINTFORM %FIRST()% {SECOND(1)} \@ THIRD() ? %FOURTH()% # text \@`)
	got := map[string]bool{}
	for _, name := range ExpressionEffectCalls(st) {
		got[name] = true
	}
	for _, name := range []string{"FIRST", "SECOND", "THIRD", "FOURTH"} {
		if !got[name] {
			t.Fatalf("missing %s: %v", name, got)
		}
	}
}

func TestExpressionPrintCallExtraction(t *testing.T) {
	for _, source := range []string{`PRINTV SIDE()`, `PRINTS TOSTR(SIDE())`, `PRINTFORMS TOSTR(SIDE())`, `PRINTBUTTON TOSTR(SIDE()), 1`, `PRINT_ABL SIDE()`} {
		got := map[string]bool{}
		for _, name := range ExpressionEffectCalls(flowir.ParseStatement(source)) {
			got[name] = true
		}
		if !got["SIDE"] {
			t.Errorf("%s: %v", source, got)
		}
	}
}
