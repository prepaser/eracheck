package ir

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestStatementIRParsesAssignments(t *testing.T) {
	at := Location{File: "main.era", Line: 2, Column: 1}
	ir := NewStatementIR(at, ParseStatement("VALUE += WRAP(ARG + 1)"))
	assignment, ok := ir.CachedAssignment()
	if ir.Location() != at || !ok {
		t.Fatalf("ir = %#v", ir)
	}
	if assignment.Operator != "+=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		t.Fatalf("assignment = %#v", assignment)
	}
	if assignment.Value.Name() != "" {
		t.Fatalf("call result cannot be an assignable operand: %#v", assignment.Value)
	}
}

func TestStatementIRRetainsParsedExpressionAndLocation(t *testing.T) {
	at := Location{File: "main.era", Line: 12, Column: 3}
	ir := NewStatementIR(at, ParseStatement("IF VALUE + 2 == 5"))
	expression := ir.CachedExpression()
	if ir.Location() != at || expression.Source() != "VALUE + 2 == 5" || !expression.Parsed {
		t.Fatalf("IR = %#v", ir)
	}
	value, ok := expression.Expr().Eval(map[string]int{"VALUE": 3})
	if !ok || value != 1 {
		t.Fatalf("value = %d, %v", value, ok)
	}
}

func TestStatementIRUsesCompactLocationAndSyntax(t *testing.T) {
	at := Location{File: "main.era", Line: 12, Column: 3}
	ir := NewStatementIR(at, ParseStatement("CALL TARGET, ARG"))
	if got := unsafe.Sizeof(ir); got > 72 {
		t.Fatalf("statement IR is %d bytes, want at most 72", got)
	}
	st := ir.Statement()
	if ir.Location() != at || st.Text != "CALL TARGET, ARG" || st.Command != "CALL" ||
		st.Target != "TARGET" || st.Operands != "TARGET, ARG" {
		t.Fatalf("round trip = %#v at %#v", st, ir.Location())
	}
	if st.TokenCount == 0 {
		t.Fatalf("retained statement token count = %d", st.TokenCount)
	}
}

func TestStatementIRUsesSharedExpressionArena(t *testing.T) {
	arena := NewExprArena()
	first := NewStatementIRInStore(NewStatementStore(arena), Location{}, ParseStatement("IF VALUE + 2 == 5"))
	second := NewStatementIRInStore(NewStatementStore(arena), Location{}, ParseStatement("RETURNF VALUE"))
	firstExpr, secondExpr := first.CachedExpression(), second.CachedExpression()
	if firstExpr.Arena != arena || secondExpr.Arena != arena {
		t.Fatal("statement operands do not share the project expression arena")
	}
	if firstExpr.Expression == 0 || secondExpr.Expression == 0 {
		t.Fatal("parsed expressions must have arena IDs")
	}
	if got, ok := firstExpr.Expr().Eval(map[string]int{"VALUE": 3}); !ok || got != 1 {
		t.Fatalf("eval = %d, %v", got, ok)
	}
}

func TestExpressionArenaPreservesExpressionShape(t *testing.T) {
	source := `WRAP(VALUES:1 + 2, "text") ? -3 # OTHER`
	arena, id, ok := ParseScratchExpr(source)
	if !ok {
		t.Fatal("expression parse failed")
	}
	if id == 0 {
		t.Fatal("arena returned an invalid expression ID")
	}
	canonical := ExpressionSourceID(&arena, id)
	if canonical == "" {
		t.Fatal("arena returned an empty expression source")
	}
	parsedArena, parsedID, parsedOK := ParseScratchExpr(canonical)
	if !parsedOK || ExpressionSourceID(&parsedArena, parsedID) != canonical {
		t.Fatalf("canonical expression did not round trip: %q", canonical)
	}
	if arena.ArgCount() != 3 {
		t.Fatalf("argument/index arena length = %d, want 3", arena.ArgCount())
	}
}

func TestFlowParsersKeepLogicalOperatorsLeftAssociative(t *testing.T) {
	legacy, legacyOK := parseLegacyExpr("1 || 0 && 0")
	if !legacyOK || legacy == nil {
		t.Fatal("legacy expression was not parsed")
	}
	if got, ok := legacy.Eval(nil); !ok || got != 0 {
		t.Fatalf("legacy value = %d, %v; want 0, true", got, ok)
	}
	arena, id, ok := ParseScratchExpr("1 || 0 && 0")
	if !ok {
		t.Fatal("expression was not parsed")
	}
	if got, ok := EvalConstID(&arena, id, nil); !ok || got != 0 {
		t.Fatalf("value = %d, %v; want 0, true", got, ok)
	}
	if got, want := ExpressionSourceID(&arena, id), "((1)||(0))&&(0)"; got != want {
		t.Fatalf("shape = %q, want %q", got, want)
	}
	legacyArena, legacyID := CompactExpression(legacy)
	if got, want := ExpressionSourceID(legacyArena, legacyID), "((1)||(0))&&(0)"; got != want {
		t.Fatalf("legacy shape = %q, want %q", got, want)
	}
}

func TestArenaParserMatchesLegacyParser(t *testing.T) {
	for _, source := range []string{
		`1 + 2 * 3`,
		`VALUE:1:(INDEX + 2)`,
		`WRAP(VALUES:1 + 2, "text") ? -3 # OTHER`,
		`A && B || !C`,
		`0x10p2 + 0b10e1`,
	} {
		legacy, legacyOK := parseLegacyExpr(source)
		arena := NewExprArena()
		id, arenaOK := ParseExprInto(arena, source)
		if arenaOK != legacyOK {
			t.Fatalf("%q parsed = %t, want %t", source, arenaOK, legacyOK)
		}
		if !legacyOK {
			continue
		}
		legacyArena, legacyID := CompactExpression(legacy)
		if got, want := ExpressionSourceID(arena, id), ExpressionSourceID(legacyArena, legacyID); got != want {
			t.Fatalf("%q shape = %q, want %q", source, got, want)
		}
	}
}

func TestArenaCallVisitorsPreserveNestedCalls(t *testing.T) {
	arena := NewExprArena()
	id, ok := ParseExprInto(arena, "OUTER(INNER(1), ARRAY:WRAP(2))")
	if !ok {
		t.Fatal("expression parse failed")
	}
	var visited []string
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node := arena.NodeAt(current)
		switch node.Kind {
		case model.ExprCall:
			visited = append(visited, arena.SymbolValue(node.Symbol()))
			for _, child := range arena.ArgSpan(node.Left, node.Count) {
				visit(child)
			}
		case model.ExprArray:
			for _, child := range arena.ArgSpan(node.Left, node.Count) {
				visit(child)
			}
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		}
	}
	visit(id)
	if !slices.Equal(visited, []string{"OUTER", "INNER", "WRAP"}) {
		t.Fatalf("visited = %#v", visited)
	}
	if !ExpressionIDHasCall(arena, id, "INNER") || ExpressionIDHasCall(arena, id, "MISSING") {
		t.Fatal("arena call lookup returned the wrong result")
	}
	for _, test := range []struct{ source, call string }{
		{"ABS(-1)", "ABS"}, {"GROTATE(-1)", "GROTATE"}, {"NOSUCH(1)", "NOSUCH"},
		{"COMMAND", ""}, {`EXPR("bad")`, "EXPR"},
	} {
		arena := NewExprArena()
		id, ok := ParseExprInto(arena, test.source)
		if !ok {
			t.Fatalf("%q did not parse", test.source)
		}
		if test.call != "" && !ExpressionIDHasCall(arena, id, test.call) {
			t.Fatalf("%q did not retain call %s", test.source, test.call)
		}
		if test.call == "" && arena.NodeAt(id).Kind != model.ExprName {
			t.Fatalf("%q is not an identifier", test.source)
		}
	}
}

func TestModelBackedExpressionArenaIsReadOnly(t *testing.T) {
	builder := model.NewIRBuilder([]string{"VALUE + 2"})
	operandID := builder.AddOperand(builder.SourceText(1, 0, 9))
	reader := builder.Reader()
	record, ok := reader.Operand(operandID)
	if !ok {
		t.Fatal("missing model operand")
	}
	arena := NewModelExprArena(reader)
	operand := ModelOperandIR(arena, record)
	if operand.Source() != "VALUE + 2" || !operand.Parsed || !arena.Contains(operand.Expression) {
		t.Fatalf("operand = %#v", operand)
	}
	if _, ok := ParseExprInto(arena, "3"); ok {
		t.Fatal("model-backed arena accepted a transient expression")
	}
}

func TestModelFlowFileMatchesLegacyLineAndFunctionProjection(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	contents := "@FIRST\nPRINT 1\n@SECOND\nPRINT 2\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	source := loaded.Project.Sources()[0]
	flowLines := make([]model.FlowLine, 0, len(source.Lines))
	for _, line := range source.Lines {
		if line.Analyze {
			flowLines = append(flowLines, model.NewFlowLine(line.Statement, line.CFGCommand))
		}
	}
	flowFile := model.NewFlowFile(source, flowLines)
	assertFlowLines(t, flowFile, flowLines)
	legacy := legacyFlowFunctions(source, flowFile)
	assertFlowFunctions(t, flowFile, legacy)
	masked := append([]model.FlowLine(nil), flowLines...)
	masked[0] = masked[0].WithEmpty()
	if got := model.NewFlowFile(source, masked).FunctionCount(); got != 1 {
		t.Fatalf("empty function header count = %d, want 1", got)
	}
}

func assertFlowLines(t *testing.T, flow model.FlowFile, want []model.FlowLine) {
	t.Helper()
	if flow.LineCount() != len(want) {
		t.Fatalf("line count = %d, want %d", flow.LineCount(), len(want))
	}
	for index, expected := range want {
		got, ok := flow.Line(index)
		if !ok || got != expected {
			t.Fatalf("line %d = %#v, %v; want %#v", index, got, ok, expected)
		}
	}
}

func assertFlowFunctions(t *testing.T, flow model.FlowFile, want []model.FlowFunctionRange) {
	t.Helper()
	if flow.FunctionCount() != len(want) {
		t.Fatalf("functions = %d, want %d", flow.FunctionCount(), len(want))
	}
	for index, expected := range want {
		got, ok := flow.Function(index)
		if !ok || got != expected {
			t.Fatalf("function %d = %#v, %v; want %#v", index, got, ok, expected)
		}
	}
}

func legacyFlowFunctions(source model.SourceFile, lines model.FlowFile) []model.FlowFunctionRange {
	var functions []model.FlowFunctionRange
	for index := 0; index < lines.LineCount(); index++ {
		line, _ := lines.Line(index)
		if line.Empty() {
			continue
		}
		record, ok := source.IR.Statement(line.Statement())
		if !ok || record.Kind != model.StatementFunction {
			continue
		}
		if len(functions) > 0 {
			functions[len(functions)-1].End = uint32(index)
		}
		functions = append(functions, model.FlowFunctionRange{
			Name: record.Name, Header: line.Statement(),
			Declaration: uint32(index), End: uint32(lines.LineCount()),
		})
	}
	return functions
}

func TestArenaParserRollsBackFailedExpression(t *testing.T) {
	arena := NewExprArena()
	nodes, args, symbols := arena.NodeCount(), arena.ArgCount(), arena.SymbolCount()
	if _, ok := ParseExprInto(arena, `CALL(1, BROKEN +)`); ok {
		t.Fatal("malformed expression parsed")
	}
	if arena.NodeCount() != nodes || arena.ArgCount() != args || arena.SymbolCount() != symbols {
		t.Fatalf("failed parse retained nodes=%d args=%d symbols=%d",
			arena.NodeCount()-nodes, arena.ArgCount()-args, arena.SymbolCount()-symbols)
	}
}

func TestStatementIRRetainsIncrementTarget(t *testing.T) {
	ir := NewStatementIR(Location{}, ParseStatement("VALUES:INDEX++"))
	target, delta := ir.CachedIncrement()
	if delta != 1 || !target.Parsed || target.Name() != "VALUES" || !target.Array {
		t.Fatalf("increment = %#v, %d", target, delta)
	}
}

func TestStatementIRRetainsTypedAssignment(t *testing.T) {
	ir := NewStatementIR(Location{}, ParseStatement("VALUES:1 += NEXT(2)"))
	assignment, found := ir.CachedAssignment()
	if !found || assignment.Operator != "+=" || assignment.Target.Name() != "VALUES" ||
		!assignment.Target.Array || !assignment.Value.Parsed {
		t.Fatalf("assignment = %#v", assignment)
	}
	call, ok := assignment.Value.Arena.Materialize(assignment.Value.Expression).(CallExpr)
	if !ok || call.Name != "NEXT" {
		t.Fatalf("value expression = %#v", assignment.Value.Arena.Materialize(assignment.Value.Expression))
	}
	st := ir.Statement()
	first, ok := st.LeadingToken()
	if !ok || first.Text != "VALUES" || st.TokenCount == 0 {
		t.Fatalf("compact syntax = first:%#v tokens:%d", first, st.TokenCount)
	}
	if got := ir.CachedCallNames(); !slices.Equal(got, []string{"NEXT"}) {
		t.Fatalf("calls = %#v", got)
	}
}

func TestStatementIRPreservesUnparsedOperand(t *testing.T) {
	ir := NewStatementIR(Location{}, ParseStatement("IF VALUE +"))
	expression := ir.CachedExpression()
	if expression.Source() != "VALUE +" || expression.Parsed {
		t.Fatalf("expression = %#v", expression)
	}
}

func TestConstantEvaluationDoesNotResurrectFailures(t *testing.T) {
	for _, source := range []string{
		"(1/0)&&0", "(1/0)||1", "(1%0)&&0", "(1%0)||1",
		"(X/0)&&0", "(X%0)||1",
		"((9223372036854775807+1)&&0)", "(1/0)?0#0", "X?(1/0)#0",
		"X && ((1/0)&&0)", "X || ((1/0)||1)", "ABS(1/0)&&0",
		"++X && 0", "X++ || 1", "--X !& 0", "X-- !| 1",
	} {
		arena := NewExprArena()
		id, parsed := ParseExprInto(arena, source)
		if !parsed {
			t.Fatal(source)
		}
		if value, ok := EvalConstID(arena, id, nil); ok {
			t.Fatalf("%s revived as %d", source, value)
		}
		if value, ok := arena.Expand(id).Eval(nil); ok {
			t.Fatalf("legacy %s revived as %d", source, value)
		}
	}
}

func TestConstantEvaluationPreservesSkippedFailures(t *testing.T) {
	for source, want := range map[string]int{
		"0&&(1/0)": 0, "1||(1/0)": 1, "0!&(1/0)": 1, "1!|(1/0)": 0,
		"1?7#(1/0)": 7, "0?(1/0)#8": 8, "X&&0": 0, "X||1": 1,
		"0&&++X": 0, "1||X++": 1,
	} {
		arena := NewExprArena()
		id, parsed := ParseExprInto(arena, source)
		if !parsed {
			t.Fatal(source)
		}
		if value, ok := EvalConstID(arena, id, nil); !ok || value != want {
			t.Fatalf("%s = %d/%v, want %d", source, value, ok, want)
		}
		if value, ok := arena.Expand(id).Eval(nil); !ok || value != want {
			t.Fatalf("legacy %s = %d/%v", source, value, ok)
		}
	}
}

func TestCompactExpressionExpansionCompatibility(t *testing.T) {
	for _, source := range []string{
		"1", "X", `"x"`, "+X", "X + 1", "X ? 1 # 2", "MAX(X, 2)", "A:1:2",
	} {
		arena, id, ok := ParseScratchExpr(source)
		if !ok {
			t.Fatalf("expression parse failed: %s", source)
		}
		expanded := arena.Expand(id)
		materialized := arena.Materialize(id)
		if expanded == nil || materialized == nil {
			t.Fatalf("expand %q = %#v / %#v", source, expanded, materialized)
		}
		got, gotOK := expanded.Eval(map[string]int{"X": 1})
		want, wantOK := materialized.Eval(map[string]int{"X": 1})
		if got != want || gotOK != wantOK {
			t.Errorf("%s expanded = %d, %v; materialized = %d, %v", source, got, gotOK, want, wantOK)
		}
	}
	arena := NewExprArena()
	if arena.Expand(99) != nil || arena.Materialize(99) != nil {
		t.Fatal("invalid expression expanded")
	}
}

func TestSummaryIndexSourcePreservesExpressionTree(t *testing.T) {
	for _, source := range []string{"A:ARG:(ARG:1)", "A:(I:0):2", "A:(I+1):(J-1)", "A:(I ? 1 # 2)"} {
		arena, id, ok := ParseScratchExpr(source)
		if !ok {
			t.Fatalf("invalid fixture %s", source)
		}
		encoded := ExpressionSourceID(&arena, id)
		parsedArena, parsedID, parsedOK := ParseScratchExpr(encoded)
		if !parsedOK || !SameExpressionNode(&arena, id, &parsedArena, parsedID) {
			t.Fatalf("expression changed: %s -> %s", source, encoded)
		}
	}
}

func TestEvalConstExpr(t *testing.T) {
	cases := []struct {
		source string
		want   int
		ok     bool
	}{
		{"1 + 2 * 3", 7, true}, {"(1 + 2) * 3", 9, true}, {"1 < 2 && 3 >= 3", 1, true},
		{"0 || 0", 0, true}, {"1 ? 4 # 5", 4, true}, {"0 ? 1 # 2 ? 3 # 4", 3, true},
		{"1 ? 0 ? 3 # 4 # 5", 0, false}, {"1 ? (0 ? 3 # 4) # 5", 4, true},
		{"0 ? 4 : 5", 0, false}, {"0x10 + 1", 17, true}, {"0b1010 + 1", 11, true},
		{"0B111", 7, true}, {"0b102", 0, false}, {"0b1_0", 0, false}, {"0x1_0", 0, false},
		{"1e2", 100, true}, {"2p3", 16, true}, {"0b10e10", 200, true}, {"0x10p2", 64, true},
		{"0x1e2", 482, true}, {"1e+2", 100, true}, {"1e+2 + 3", 103, true}, {"1e-2", 0, true},
		{"9007199254740993e1", 90071992547409920, true}, {"1e2147483647", 0, false},
		{"ABS(-3) + MAX(1, 5)", 8, true}, {"MIN(3, 2, 4)", 2, true}, {"SIGN(-7)", -1, true},
		{"LIMIT(9, 2, 4)", 4, true}, {"LIMIT(3, 5, 1)", 5, true}, {"GETBIT(10, 3)", 1, true},
		{"GETBIT(10, 64)", 0, false}, {"INRANGE(4, 4, 6)", 1, true}, {"SQRT(81)", 9, true},
		{"SQRT(-1)", 0, false}, {"CBRT(1)", 1, true}, {"LOG(1) + LOG10(1)", 0, true},
		{"EXPONENT(0)", 1, true}, {"POWER(2, 10)", 1024, true}, {"POWER(-1, -3)", -1, true},
		{"POWER(-1, 9007199254740991)", -1, true}, {"POWER(-1, 9007199254740992)", 1, true},
		{"POWER(-1, 9007199254740993)", 0, false}, {"POWER(-1, -9007199254740993)", 0, false},
		{"POWER(2, -3)", 0, true}, {"POWER(2, 54)", 0, false}, {"COLOR_FROMRGB(255, 128, 0)", 0xff8000, true},
		{"1 << 3 | 2", 10, true}, {"~0 & 7", 7, true}, {"0 && UNKNOWN", 0, true}, {"1 || UNKNOWN", 1, true},
		{"1 ? 4 # UNKNOWN", 4, true}, {"9223372036854775807 + 1", 0, false}, {"1 << 64", 0, false},
		{"KNOWN + 1", 3, true}, {"KNOWN == 1", 0, true}, {"CFLAG:KNOWN == 1", 0, false}, {"UNKNOWN", 0, false}, {"1 / 0", 0, false},
	}
	for _, tc := range cases {
		got, ok := EvalConstExpr(tc.source, map[string]int{"KNOWN": 2})
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q = (%d, %v), want (%d, %v)", tc.source, got, ok, tc.want, tc.ok)
		}
	}
}

func TestExpressionUsesEmueraOperatorPrecedence(t *testing.T) {
	for source, want := range map[string]int{
		"1 || 0 && 0": 0, "1 | 2 & 0": 0, "2 == 1 < 2": 0,
		"1 ^^ 0": 1, "1 !& 1": 0, "0 !| 0": 1,
	} {
		if got, ok := EvalConstExpr(source, nil); !ok || got != want {
			t.Errorf("%q = (%d, %v), want %d", source, got, ok, want)
		}
	}
}

func TestExpressionRejectsUnclosedEscapedQuote(t *testing.T) {
	for _, source := range []string{`"unterminated`, `"escaped\"`} {
		if _, _, ok := ParseScratchExpr(source); ok {
			t.Fatalf("parsed unclosed string %q", source)
		}
	}
	for _, source := range []string{`"escaped\"quote"`, "\"joined\\\nline\""} {
		if _, _, ok := ParseScratchExpr(source); !ok {
			t.Fatalf("valid escaped string rejected: %q", source)
		}
	}
}

func TestArrayIndexStopsBeforeBinaryOperator(t *testing.T) {
	x, ok := parseLegacyExpr("LOCAL:1 % 3")
	if !ok {
		t.Fatal("expression parse failed")
	}
	binary, ok := x.(BinaryExpr)
	if !ok || binary.Op != "%" {
		t.Fatalf("%#v", x)
	}
	array, ok := binary.Left.(ArrayExpr)
	if !ok || len(array.Indices) != 1 {
		t.Fatalf("%#v", x)
	}
}

func TestKeyMatchesUnicodeUppercase(t *testing.T) {
	for value := rune(0); value <= 0x10ffff; value++ {
		source := " \t" + string(value) + " \n"
		if got, want := Key(source), strings.ToUpper(TrimSourceSpace(source)); got != want {
			t.Fatalf("%U: key=%q, want %q", value, got, want)
		}
	}
}

func TestStatementParser(t *testing.T) {
	st := ParseStatement(`CALLF 대상(1, "x;not comment") ; comment`)
	if st.Command != "CALLF" || st.Target != "대상" || st.Operands != `대상(1, "x;not comment")` {
		t.Fatalf("%+v", st)
	}
	if refs := StatementExprCalls(st); len(refs) != 0 {
		t.Fatalf("call target duplicated as expression ref: %q", refs)
	}
	if refs := StatementExprCalls(ParseStatement(`PRINTL text(F())`)); len(refs) != 0 {
		t.Fatalf("raw print parsed as expression calls: %q", refs)
	}
	if refs := StatementExprCalls(ParseStatement(`LOCALS '= (VALUE)`)); len(refs) != 0 {
		t.Fatalf("string assignment marker parsed as expression call: %q", refs)
	}
	label := ParseStatement(`$라벨 ; comment`)
	if label.Kind != model.StatementLabel || label.Name != "라벨" {
		t.Fatalf("%+v", label)
	}
}

func TestNonnumericLiteralProbeDoesNotAllocate(t *testing.T) {
	if allocations := testing.AllocsPerRun(1000, func() {
		if _, ok := model.ParseIntLiteral("VARIABLE"); ok {
			t.Fatal("identifier parsed as an integer")
		}
	}); allocations != 0 {
		t.Fatalf("identifier probe allocated %.2f objects", allocations)
	}
}

func TestSameExpressionRefComparesIndependentArenas(t *testing.T) {
	leftArena, leftID, leftOK := ParseScratchExpr("ARG + 1")
	rightArena, rightID, rightOK := ParseScratchExpr("ARG + 1")
	differentArena, differentID, differentOK := ParseScratchExpr("ARG + 2")
	if !leftOK || !rightOK || !differentOK {
		t.Fatal("failed to parse expression fixtures")
	}
	if !SameExpressionNode(&leftArena, leftID, &rightArena, rightID) {
		t.Fatal("equivalent expressions from independent arenas differ")
	}
	if SameExpressionNode(&leftArena, leftID, &differentArena, differentID) {
		t.Fatal("different expressions with independent IDs compare equal")
	}
}

func TestStatementIRParsesCaseRangeExpressions(t *testing.T) {
	ir := NewStatementIR(Location{}, ParseStatement("CASE 10 TO (920 - 1)"))
	clauses := ir.CachedCaseClauses()
	if len(clauses) != 1 || len(clauses[0].Values) != 2 {
		t.Fatalf("case clauses = %#v", clauses)
	}
	low, lowOK := EvalOperandConst(clauses[0].Values[0], nil)
	high, highOK := EvalOperandConst(clauses[0].Values[1], nil)
	if !lowOK || !highOK || low != 10 || high != 919 {
		t.Fatalf("CASE range = (%d, %t)..(%d, %t)", low, lowOK, high, highOK)
	}
}

func TestStatementIRKeepsQuotedCaseValueContainingTo(t *testing.T) {
	clauses := NewStatementIR(Location{}, ParseStatement(`CASE "A TO B"`)).CachedCaseClauses()
	if len(clauses) != 1 || len(clauses[0].Values) != 1 || clauses[0].Values[0].Source() != `"A TO B"` {
		t.Fatalf("case clauses = %#v", clauses)
	}
}

func TestLegacyCaseComparisonPreservesUnicodeSourceAfterCaseConversion(t *testing.T) {
	clauses := NewStatementIR(Location{}, ParseStatement("CASE ıS >= ſ")).CachedCaseClauses()
	if len(clauses) != 1 || !clauses[0].Comparison || clauses[0].Operator != ">=" {
		t.Fatalf("clauses = %#v", clauses)
	}
	if len(clauses[0].Values) != 1 || clauses[0].Values[0].Source() != "ſ" {
		t.Fatalf("values = %#v", clauses[0].Values)
	}
}
