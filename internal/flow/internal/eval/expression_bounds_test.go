package eval

import (
	"fmt"
	"math"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func assertPrivateAbstractEval(t *testing.T, source string, values flowvalue.Env, want flowvalue.Value) {
	t.Helper()
	got := evalTestExpression(source, values)
	if !flowvalue.SameProofValue(got, want) {
		t.Fatalf("%s = %#v, want %#v", source, got, want)
	}
}

func TestEvalAbstractExpr(t *testing.T) {
	assertPrivateAbstractEval(t, "X + 2", flowvalue.Env{"X": flowvalue.Interval(1, 3)}, flowvalue.Interval(3, 5))
	assertPrivateAbstractEval(t, "X < 4", flowvalue.Env{"X": flowvalue.Interval(1, 3)}, flowvalue.Constant(1))
	assertPrivateAbstractEval(t, "X ? 2 # 4", flowvalue.Env{"X": flowvalue.Interval(0, 1)}, flowvalue.Interval(2, 4))
	assertPrivateAbstractEval(t, "TABLE:1:2", flowvalue.Env{"$ARRAY:TABLE:1:2": flowvalue.Constant(7)}, flowvalue.Constant(7))
	assertPrivateAbstractEval(t, `"a" + "b" == "ab"`, nil, flowvalue.Constant(1))
	for source, want := range map[string]int{"~X": -4, "X << 2": 12, "X & 1": 1} {
		assertPrivateAbstractEval(t, source, flowvalue.Env{"X": flowvalue.Constant(3)}, flowvalue.Constant(want))
	}
	for source, want := range map[string]flowvalue.Value{
		"MAX(X, 4)":              flowvalue.Interval(4, 4),
		"MIN(X, 2)":              flowvalue.Interval(1, 2),
		"LIMIT(X, 2, 4)":         flowvalue.Interval(2, 3),
		"RAND(4)":                flowvalue.Interval(0, 3),
		"RAND(2, 4)":             flowvalue.Interval(2, 3),
		"LIMIT(X, 4, 6)":         flowvalue.Constant(4),
		"GETBIT(3, 1)":           flowvalue.Constant(1),
		"INRANGE(X, 0, 4)":       flowvalue.Constant(1),
		"X / 2":                  flowvalue.Interval(0, 1),
		"X % 2":                  flowvalue.Interval(0, 1),
		"(X - 4) % 3":            flowvalue.Interval(-2, 0),
		"0 && UNKNOWN":           flowvalue.Constant(0),
		"1 || UNKNOWN":           flowvalue.Constant(1),
		"ABS(-X)":                flowvalue.Interval(1, 3),
		"SIGN(X - 4)":            flowvalue.Constant(-1),
		"SIGN(X - 1)":            flowvalue.Interval(0, 1),
		"SIGN(X - 3)":            flowvalue.Interval(-1, 0),
		`TOSTR(12)`:              flowvalue.StringConstant("12"),
		`TOINT("12")`:            flowvalue.Constant(12),
		`STRCOUNT("aaaa", "aa")`: flowvalue.Constant(2),
	} {
		assertPrivateAbstractEval(t, source, flowvalue.Env{"X": flowvalue.Interval(1, 3)}, want)
	}
}

func TestGroupPredicatesRetainResultBounds(t *testing.T) {
	values := flowvalue.Env{"X": flowvalue.Interval(0, 2), "Y": flowvalue.Interval(1, 3), "Z": flowvalue.Interval(2, 4)}
	for source, want := range map[string]flowvalue.Value{
		"GROUPMATCH(X, Y, Z)": flowvalue.Interval(0, 2),
		"NOSAMES(X, Y, Z)":    flowvalue.Interval(0, 1),
		"ALLSAMES(X, Y, Z)":   flowvalue.Interval(0, 1),
	} {
		assertPrivateAbstractEval(t, source, values, want)
	}
}

func TestAbstractModuloBounds(t *testing.T) {
	for min := -8; min <= 8; min++ {
		for max := min; max <= 8; max++ {
			for divisor := -8; divisor <= 8; divisor++ {
				assertPrivateAbstractModuloRange(t, min, max, divisor)
			}
		}
	}
}

func assertPrivateAbstractModuloRange(t *testing.T, minValue, maxValue, divisor int) {
	t.Helper()
	if divisor == 0 {
		return
	}
	got := EvalAbstractBinary("%", flowvalue.Interval(minValue, maxValue), flowvalue.Constant(divisor))
	if !got.Known() {
		t.Fatalf("%d..%d %% %d is unknown", minValue, maxValue, divisor)
	}
	for value := minValue; value <= maxValue; value++ {
		remainder := value % divisor
		if remainder < got.Min || remainder > got.Max {
			t.Fatalf("%d..%d %% %d: %d outside %+v", minValue, maxValue, divisor, remainder, got)
		}
	}
}

func TestAbstractNumericBinaryDoesNotAllocate(t *testing.T) {
	left, right := flowvalue.Interval(-12, 34), flowvalue.Interval(2, 7)
	for _, op := range []string{"+", "-", "*", "/", "<", "&&"} {
		if got := testing.AllocsPerRun(1000, func() {
			_ = EvalAbstractBinary(op, left, right)
		}); got != 0 {
			t.Fatalf("%s allocated %.2f times per evaluation", op, got)
		}
	}
}

func TestAbstractStringConcatenationWidensBeforeUnboundedGrowth(t *testing.T) {
	within := strings.Repeat("a", flowvalue.MaxTrackedStringBytes-1)
	if got := EvalAbstractBinary("+", flowvalue.StringConstant(within), flowvalue.StringConstant("b")); got.Text != within+"b" {
		t.Fatalf("boundary concatenation = %#v", got)
	}
	if got := EvalAbstractBinary("+", flowvalue.StringConstant(within), flowvalue.StringConstant("bc")); got.Tracked() {
		t.Fatalf("oversized concatenation remained tracked: %#v", got)
	}
	if got := EvalAbstractBinary("+", flowvalue.StringConstant("value"), flowvalue.StringConstant("")); got.Text != "value" {
		t.Fatalf("empty suffix changed value: %#v", got)
	}
}

func TestAbstractStringRepetition(t *testing.T) {
	text := flowvalue.StringConstant("ab")
	for _, operands := range [][2]flowvalue.Value{{text, flowvalue.Constant(3)}, {flowvalue.Constant(3), text}} {
		if got := EvalAbstractBinary("*", operands[0], operands[1]); got != flowvalue.StringConstant("ababab") {
			t.Fatalf("repetition = %#v", got)
		}
	}
	for _, count := range []int{-1, 10000, flowvalue.MaxTrackedStringBytes/2 + 1} {
		if got := EvalAbstractBinary("*", text, flowvalue.Constant(count)); got.Tracked() {
			t.Fatalf("repetition count %d = %#v", count, got)
		}
	}
	if got := EvalAbstractBinary("*", text, flowvalue.Constant(0)); got != flowvalue.StringConstant("") {
		t.Fatalf("empty repetition = %#v", got)
	}
}

func TestStateAndCollectionMethodsRetainResultBounds(t *testing.T) {
	emuera := flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
	for source, want := range map[string]flowvalue.Value{
		"CURRENTREDRAW()":                 flowvalue.Interval(0, 1),
		"LINEISEMPTY()":                   flowvalue.Interval(0, 1),
		"GETCOLOR()":                      flowvalue.Interval(0, 0xffffff),
		"COLOR_FROMRGB(X, X, X)":          flowvalue.Interval(0, 0xffffff),
		"COLOR_FROMRGB(1, 2, 3)":          flowvalue.Constant(0x010203),
		`COLOR_FROMNAME("unknown")`:       flowvalue.Interval(-1, 0xffffff),
		"GETSTYLE()":                      flowvalue.Interval(0, 15),
		"GGETPEN(X)":                      flowvalue.Interval(0, 0xffffffff),
		"GGETFONTSTYLE(X)":                flowvalue.Interval(0, 15),
		"GGETCOLOR(X, X, X)":              flowvalue.Interval(-1, 0xffffffff),
		`SPRITEGETCOLOR("s", X, X)`:       flowvalue.Interval(-1, 0xffffffff),
		`MAP_HAS("m", "k")`:               flowvalue.Interval(-1, 1),
		`MAP_SIZE("m")`:                   flowvalue.Interval(-1, flowir.IntMax()),
		`DT_COLUMN_EXIST("d", "c")`:       flowvalue.Interval(-1, flowir.IntMax()),
		`DT_ROW_LENGTH("d")`:              flowvalue.Interval(-1, flowir.IntMax()),
		`DT_CELL_ISNULL("d", X, "c")`:     flowvalue.Interval(-2, 1),
		`DT_CELL_SET("d", X, "c", X, X)`:  flowvalue.Interval(-3, 1),
		`XML_GET("d", "/")`:               flowvalue.Interval(-1, flowir.IntMax()),
		`XML_SET_BYNAME("d", "/", "v")`:   flowvalue.Interval(-1, flowir.IntMax()),
		`XML_ADDNODE("d", "/", "<n/>")`:   flowvalue.Interval(-1, flowir.IntMax()),
		`XML_REMOVENODE_BYNAME("d", "/")`: flowvalue.Interval(-1, flowir.IntMax()),
		`XML_REPLACE("d", "<n/>")`:        flowvalue.Interval(-1, flowir.IntMax()),
		"FINDCHARA(CFLAG, X)":             flowvalue.Interval(-1, flowir.IntMax()),
		"FINDELEMENT(A, X)":               flowvalue.Interval(-1, flowir.IntMax()),
		"GETCHARA(X)":                     flowvalue.Interval(-1, flowir.IntMax()),
		"FIND_CHARADATA()":                flowvalue.Interval(0, flowir.IntMax()),
		`ENUMFUNCWITH("f")`:               flowvalue.Interval(0, flowir.IntMax()),
		`ENUMVARBEGINSWITH("v", NAMES)`:   flowvalue.Interval(0, flowir.IntMax()),
		`ENUMFILES("erb")`:                flowvalue.Interval(-1, flowir.IntMax()),
		"MATCH(A, X)":                     flowvalue.Interval(0, flowir.IntMax()),
		`REGEXPMATCH(S, "x")`:             flowvalue.Interval(0, flowir.IntMax()),
		"STRCOUNT(S, PATTERN)":            flowvalue.Interval(0, flowir.IntMax()),
		"STRLENS(S)":                      flowvalue.Interval(0, flowir.IntMax()),
		"HTML_STRINGLINES(S, X)":          flowvalue.Interval(0, flowir.IntMax()),
		"STRFIND(S, PATTERN)":             flowvalue.Interval(-1, flowir.IntMax()),
		`GETNUM(ABL, "name")`:             flowvalue.Interval(-1, flowir.IntMax()),
		"GETNUMB(TABLE, KEYNAME)":         flowvalue.Interval(-1, flowir.IntMax()),
		`CHKFONT(FONTNAME)`:               flowvalue.Interval(0, 1),
		"CHKDATA(SLOT)":                   flowvalue.Interval(0, 4),
		`CHKCHARADATA(FILE)`:              flowvalue.Interval(0, 4),
		"ARRAYMSORTEX(KEYS, NAMES)":       flowvalue.Interval(0, 1),
		"SAVETEXT(TEXT, SLOT)":            flowvalue.Interval(0, 1),
		"SPRITEDISPOSEALL(X)":             flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"VARSIZE(NAME, X)":                flowvalue.Interval(0, flowir.IntMax()),
		"MAP_RELEASE(NAME)":               flowvalue.Constant(1),
		"SETVAR(NAME, X)":                 flowvalue.Unknown(),
		"VARSETEX(NAME, X)":               flowvalue.Unknown(),
		"SETANIMETIMER(X)":                flowvalue.Constant(1),
		"SETTEXTBOX(TEXT)":                flowvalue.Constant(1),
		"MOVETEXTBOX(X, X, X)":            flowvalue.Constant(1),
		"CLIENTWIDTH()":                   flowvalue.Interval(0, flowir.IntMax()),
		"GWIDTH(GID)":                     flowvalue.Interval(0, flowir.IntMax()),
		"GGETFONTSIZE(GID)":               flowvalue.Interval(0, flowir.IntMax()),
		"GGETPENWIDTH(GID)":               flowvalue.Unknown(),
		"GGETTEXTSIZE(TEXT, FONT, X)":     flowvalue.Interval(0, flowir.IntMax()),
		"SPRITEWIDTH(NAME)":               flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"SPRITEPOSX(NAME)":                flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"MOUSEY()":                        flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"GETMEMORYUSAGE()":                flowvalue.Interval(0, flowir.IntMax()),
		"GETTIME()":                       flowvalue.Interval(10101000000000, 99991231235959999),
		"GETMILLISECOND()":                flowvalue.Interval(0, 315537897599999),
		"GETSECOND()":                     flowvalue.Interval(0, 315537897599),
		"SAVENOS()":                       flowvalue.Interval(20, 80),
		"PRINTCLENGTH()":                  flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"PRINTCPERLINE()":                 flowvalue.Interval(math.MinInt32, math.MaxInt32),
		"INRANGEARRAY(A, X, X)":           flowvalue.Interval(0, flowir.IntMax()),
		"INRANGECARRAY(CFLAG, X, X)":      flowvalue.Interval(0, flowir.IntMax()),
		`DT_ROW_SET("d", X)`:              flowvalue.Interval(-2, flowir.IntMax()),
		`DT_ROW_SET("d", X, "name", X)`:   flowvalue.Interval(-2, flowir.IntMax()),
		"GETPALAMLV(X, 10)":               flowvalue.Interval(0, 10),
		"GETEXPLV(X, -3)":                 flowvalue.Constant(-3),
	} {
		emuera["X"] = flowvalue.Interval(0, 3)
		if got := evalTestExpression(source, emuera); !flowvalue.SameProofValue(got, want) {
			t.Fatalf("%s = %#v, want %#v", source, got, want)
		}
	}
}

func TestBoundedMethodsRequireValidArgumentCounts(t *testing.T) {
	for _, source := range []string{
		"GETCOLOR(X)",
		"GGETCOLOR(X, X)",
		`MAP_HAS("m")`,
		`DT_CELL_SET("d", X)`,
		`XML_ADDNODE("d", "/")`,
	} {
		if got := evalTestExpression(source, flowvalue.Env{"X": flowvalue.Constant(0)}); got.Known() {
			t.Fatalf("%s: got %+v, want unknown", source, got)
		}
	}
}

func TestAbstractBinaryIntervalsAreSound(t *testing.T) {
	ops := []string{"+", "-", "*", "/", "==", "!=", "<", "<=", ">", ">=", "&&", "||", "^^", "!&", "!|"}
	for leftMin := -3; leftMin <= 3; leftMin++ {
		for leftMax := leftMin; leftMax <= 3; leftMax++ {
			for rightMin := -3; rightMin <= 3; rightMin++ {
				for rightMax := rightMin; rightMax <= 3; rightMax++ {
					assertPrivateAbstractBinaryInterval(t, ops, leftMin, leftMax, rightMin, rightMax)
				}
			}
		}
	}
}

func assertPrivateAbstractBinaryInterval(t *testing.T, ops []string, leftMin, leftMax, rightMin, rightMax int) {
	t.Helper()
	for _, op := range ops {
		abstract := EvalAbstractBinary(op, flowvalue.Interval(leftMin, leftMax), flowvalue.Interval(rightMin, rightMax))
		if !abstract.Known() {
			continue
		}
		for left := leftMin; left <= leftMax; left++ {
			for right := rightMin; right <= rightMax; right++ {
				actual, ok := (flowir.BinaryExpr{Op: op, Left: flowir.IntExpr(left), Right: flowir.IntExpr(right)}).Eval(nil)
				if ok && (actual < abstract.Min || actual > abstract.Max) {
					t.Fatalf("%d..%d %s %d..%d produced %d outside %+v", leftMin, leftMax, op, rightMin, rightMax, actual, abstract)
				}
			}
		}
	}
}

func TestAbstractConditionRefinementIsSound(t *testing.T) {
	sources := []string{
		"X < Y", "X <= Y", "X == Y", "X != Y", "X >= -1 && X <= 1",
		"X < 0 || X > 0", "!(X == Y)", "X < Y && Y <= 1", "X >= Y || X == -2",
	}
	for _, source := range sources {
		operand := newOperandIR(source)
		if !operand.Parsed {
			t.Fatal(source)
		}
		assertPrivateConditionRefinementRanges(t, source, operand)
	}
}

func assertPrivateConditionRefinementRanges(t *testing.T, source string, operand flowir.OperandIR) {
	t.Helper()
	for xMin := -2; xMin <= 2; xMin++ {
		for xMax := xMin; xMax <= 2; xMax++ {
			for yMin := -2; yMin <= 2; yMin++ {
				for yMax := yMin; yMax <= 2; yMax++ {
					initial := flowvalue.Env{"X": flowvalue.Interval(xMin, xMax), "Y": flowvalue.Interval(yMin, yMax)}
					for _, truth := range []bool{false, true} {
						refined, feasible := RefineConditionID(initial, operand.Arena, operand.Expression, truth)
						for xv := xMin; xv <= xMax; xv++ {
							for yv := yMin; yv <= yMax; yv++ {
								actual := EvalAbstractID(operand.Arena, operand.Expression, flowvalue.Env{"X": flowvalue.Constant(xv), "Y": flowvalue.Constant(yv)})
								if !actual.IsConstant() || actual.Min != flowir.BoolInt(truth) {
									continue
								}
								if !feasible || refined == nil || xv < refined["X"].Min || xv > refined["X"].Max || yv < refined["Y"].Min || yv > refined["Y"].Max {
									t.Fatalf("%s=%t loses X=%d Y=%d from %+v", source, truth, xv, yv, initial)
								}
							}
						}
					}
				}
			}
		}
	}
}

func TestAbstractForRefinementIsSound(t *testing.T) {
	for start := -3; start <= 3; start++ {
		for end := -3; end <= 3; end++ {
			for step := -3; step <= 3; step++ {
				assertPrivateAbstractForRefinement(t, start, end, step)
			}
		}
	}
}

func assertPrivateAbstractForRefinement(t *testing.T, start, end, step int) {
	t.Helper()
	if step == 0 {
		return
	}
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(fmt.Sprintf("FOR I, %d, %d, %d", start, end, step)))
	refined, feasible := RefineForEdgeIR(nil, ir, true)
	values := []int{}
	if step > 0 {
		for value := start; value < end; value += step {
			values = append(values, value)
		}
	} else {
		for value := start; value > end; value += step {
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		if feasible {
			t.Fatalf("empty FOR %d,%d,%d is feasible", start, end, step)
		}
		return
	}
	if !feasible {
		t.Fatalf("non-empty FOR %d,%d,%d is infeasible", start, end, step)
	}
	for _, value := range values {
		if value < refined["I"].Min || value > refined["I"].Max {
			t.Fatalf("FOR %d,%d,%d loses %d from %+v", start, end, step, value, refined["I"])
		}
	}
}

func TestEmueraLogicalShortCircuitSkipsInvalidRightOperand(t *testing.T) {
	cases := map[string]int{
		"0 && 1 / 0":   0,
		"1 || 1 / 0":   1,
		"0 !& 1 / 0":   1,
		"1 !| 1 / 0":   0,
		"UNKNOWN && 0": 0,
		"UNKNOWN || 1": 1,
		"UNKNOWN !& 0": 1,
		"UNKNOWN !| 1": 0,
	}
	for source, want := range cases {
		if got, ok := flowir.EvalConstExpr(source, nil); !ok || got != want {
			t.Errorf("%q = (%d, %v), want %d", source, got, ok, want)
		}
	}
}
