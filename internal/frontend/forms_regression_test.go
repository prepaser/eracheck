package frontend

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMalformedFormattedSourceIsInvalid(t *testing.T) {
	for _, source := range []string{
		"@MAIN\nVALUE = \\@1?LEFT()#RIGHT()\n",
		"@MAIN\nVALUE = @\"%LEFT(1)\"\n",
		"@MAIN\nPRINTS @\"\\@1?left@\"\n",
	} {
		file, candidates := preprocessFixture(source, Request{})
		if len(candidates) != 1 || candidates[0].Code != "ERA159" {
			t.Fatalf("source=%q candidates=%#v", source, candidates)
		}
		record, ok := file.IR.Statement(file.Lines[1].Statement)
		if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
			t.Fatalf("source=%q record=%#v", source, record)
		}
	}
}

func TestMalformedFormattedSyntaxIgnoresRawAndUncertainText(t *testing.T) {
	for _, test := range []struct {
		source string
		want   string
	}{
		{"@MAIN\nPRINTL \\@hello\n", ""},
		{"@MAIN\n; \\@hello\n", ""},
		{"@MAIN\nPRINTFORM @\"%LEFT(1)\"\n", "ERA159"},
		{"[IF UNKNOWN]\nVALUE = \\@1?LEFT()#RIGHT()\n[ENDIF]\n", ""},
	} {
		_, candidates := preprocessFixture(test.source, Request{})
		if test.want == "" && len(candidates) != 0 || test.want != "" && (len(candidates) != 1 || candidates[0].Code != test.want) {
			t.Fatalf("source=%q candidates=%#v", test.source, candidates)
		}
	}
}

func TestNestedFormattedStringInterpolation(t *testing.T) {
	source := `@"%USER_OUTER(@"x%USER_INNER(@"%USER_TEXT%", 1)%y", "z", )%"`
	if got := formattedStringEnd(source, 0); got != len(source)-1 {
		t.Fatalf("formattedStringEnd(%q) = %d", source, got)
	}
	if malformedFormattedSyntaxWithCommand("CALL F("+source+")", "CALL") {
		t.Fatal("valid nested interpolation rejected")
	}
}

func TestFormattedSpansRecognizeNestedConditionals(t *testing.T) {
	for _, test := range []struct {
		source string
		want   []string
	}{
		{`\@USER_F(0,,2)?{LEFT()}#no\@`, []string{"USER_F", "LEFT"}},
		{`\@FLAG?\@1?{LEFT()}#{RIGHT()}\@#{TAIL()}\@`, []string{"LEFT", "RIGHT", "TAIL"}},
		{`\@1?\@2?\@3?{LEFT()}#{MIDDLE()}\@#{INNER()}\@#{RIGHT()}\@`, []string{"LEFT", "MIDDLE", "INNER", "RIGHT"}},
	} {
		if end := formattedRegionEnd(test.source, 0); end != len(test.source)-2 {
			t.Fatalf("nested formatted end=%d want=%d", end, len(test.source)-2)
		}
		calls := formattedExpressionCalls(test.source)
		got := make(map[string]bool, len(calls))
		for _, call := range calls {
			got[call.target] = true
		}
		if len(got) != len(test.want) {
			t.Fatalf("nested formatted calls=%#v", calls)
		}
		for _, name := range test.want {
			if !got[name] {
				t.Fatalf("nested formatted calls=%#v", calls)
			}
		}
	}
}

func TestDeepFormattedFallbackIgnoresUnrelatedRawSpace(t *testing.T) {
	source := strings.Repeat(`\@1?VALUE#OTHER\@`, maxFormattedDepth+1) + "raw　"
	if containsUnallowedFullWidthSpace(source) {
		t.Fatal("raw full-width space was attributed to a formatted expression")
	}
}

func TestFormattedClosingMarkerDoesNotConsumeRawQuestion(t *testing.T) {
	for _, test := range []struct {
		source, prefix, suffix string
	}{
		{`\@1?left#right\@ Is it? \@0?yes#no\@`, "PRINTFORM ", ""},
		{`\@1?left#right\@ A ? \@0?yes#no\@`, `CALL F, @"`, `"`},
	} {
		firstClose := strings.Index(test.source[2:], `\@`) + 2
		if end := formattedRegionEnd(test.source, 0); end != firstClose {
			t.Fatalf("formatted end=%d want=%d", end, firstClose)
		}
		if malformedFormattedSyntax(test.prefix + test.source + test.suffix) {
			t.Fatalf("sibling formatted source was marked malformed: %q", test.source)
		}
	}
}

func TestFormattedSingleBranchConditionalTerminators(t *testing.T) {
	valid := `\@1?left\@`
	if end := formattedRegionEnd(valid, 0); end != len(valid)-2 {
		t.Fatalf("escaped terminator end=%d want=%d", end, len(valid)-2)
	}
	if malformedFormattedSyntax(`PRINTFORM @"` + valid + `"`) {
		t.Fatal("escaped terminator was marked malformed")
	}
	if !malformedFormattedSyntax(`PRINTFORM @"\@1?left@"`) {
		t.Fatal("bare terminator was accepted")
	}
	if !malformedFormattedSyntax(`PRINTFORM @"\@?left@"`) {
		t.Fatal("empty condition was not marked malformed")
	}
	if malformedFormattedSyntax(`PRINTFORM @"\@1?left@middle\@"`) {
		t.Fatal("literal at-sign in the branch was rejected")
	}
}

func TestFormattedMarkersRespectRawText(t *testing.T) {
	for _, source := range []string{
		`@MAIN` + "\n" + `PRINTFORML \@1? a\\@b # c \@` + "\nRETURN\n",
		`@MAIN` + "\n" + `PRINTFORML \@1? a"b # c \@` + "\nRETURN\n",
		`@MAIN` + "\n" + `PRINTFORML \@1? a # b"c \@` + "\nRETURN\n",
		`@MAIN` + "\n" + `PRINTFORML text"raw \@1? x # y \@` + "\nRETURN\n",
	} {
		_, candidates := preprocessFixture(source, Request{})
		for _, candidate := range candidates {
			if candidate.Code == "ERA159" {
				t.Errorf("valid FORM %q: %#v", source, candidates)
			}
		}
	}
	_, candidates := preprocessFixture("@MAIN\nPRINTFORML \\@\\@0?\\@\\@\nRETURN\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("malformed nested FORM: %#v", candidates)
	}
	_, candidates = preprocessFixture("@MAIN\n"+`PRINTFORML text"raw \@1? x`+"\nRETURN\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("unclosed FORM after a literal quote: %#v", candidates)
	}
	_, candidates = preprocessFixture("@MAIN\n"+`PRINTFORML \@1? %TOSTR(1) # x \@`+"\nRETURN\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("unclosed FORM interpolation: %#v", candidates)
	}
}

func TestFormattedExpressionSpansPreserveLiteralEscapes(t *testing.T) {
	for _, source := range []string{
		`PRINTFORML text;{1/0}`,
		`PRINTFORML \{GETNUM(ITEMPRICE,"",++USER_X)\}{1/0}`,
		`PRINTFORML \%TOSTR(1/0)\%{1/0}`,
	} {
		for _, spans := range [][]expressionSpan{
			formattedExpressionSpansWithPolicy(source, model.DefaultSyntaxPolicy()),
			formattedEvaluatedExpressionSpansWithPolicy(source, model.DefaultSyntaxPolicy()),
		} {
			if len(spans) != 1 || source[spans[0].start:spans[0].end] != "1/0" {
				t.Errorf("spans for %q = %#v", source, spans)
			}
		}
	}
}

func TestFormattedBranchQuotesAndEscapedSeparators(t *testing.T) {
	for _, test := range []struct {
		source, want string
	}{
		{`\@1? a"b {LIVE()} # {DEAD()} \@`, "LIVE()"},
		{`\@0? a"b {DEAD()} # {LIVE()} \@`, "LIVE()"},
		{`\@1? a\#b {LIVE()} # {DEAD()} \@`, "LIVE()"},
	} {
		spans := formattedEvaluatedExpressionSpansWithPolicy(test.source, model.DefaultSyntaxPolicy())
		if len(spans) != 2 || test.source[spans[1].start:spans[1].end] != test.want {
			t.Errorf("spans for %q = %#v", test.source, spans)
		}
	}
}

func TestFormattedExpressionCallsContinueAfterActiveNestedMarkers(t *testing.T) {
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern}
	for _, source := range []string{
		`PRINTS @"{MISSING_A() ;!; + MISSING_B()}"`,
		`PRINTS @"%MISSING_A() ;!; + MISSING_B()%"`,
		`PRINTS @"\@MISSING_A() ;!; + MISSING_B()?left#right\@"`,
	} {
		calls := formattedStringExpressionCallsWithPolicy(source, policy)
		if len(calls) != 2 || calls[0].target != "MISSING_A" || calls[1].target != "MISSING_B" {
			t.Fatalf("calls for %q = %#v", source, calls)
		}
	}
}

func TestFormattedExpressionCallsRespectDebugNestedMarkers(t *testing.T) {
	source := `PRINTS @"{MISSING_A() ;#; + MISSING_B()}"`
	for _, test := range []struct {
		debug int
		want  int
	}{
		{debug: 0, want: 1},
		{debug: 1, want: 2},
	} {
		policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern, Debug: test.debug != 0}
		calls := formattedStringExpressionCallsWithPolicy(source, policy)
		if len(calls) != test.want {
			t.Fatalf("debug=%v calls=%#v", policy.Debug, calls)
		}
	}
	condition := `PRINTS @"\@MISSING_A() ;#; + MISSING_B()?left#right\@"`
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern, Debug: true}
	calls := formattedStringExpressionCallsWithPolicy(condition, policy)
	if len(calls) != 2 || calls[0].target != "MISSING_A" || calls[1].target != "MISSING_B" {
		t.Fatalf("debug condition calls=%#v", calls)
	}
}

func TestStatementCallsNormalizeFormattedWholeExpressions(t *testing.T) {
	source := `PRINTS @"{MISSING_A() ;!; + MISSING_B()}"`
	statement := model.ParseStatementWithPolicy(source, model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern})
	policy := model.ExpressionPolicy{Mode: model.ExpressionEvaluationWhole}
	calls := statementCallsWithPolicy(statement, policy, true, false, model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern})
	if len(calls) != 2 || calls[0].target != "MISSING_A" || calls[1].target != "MISSING_B" {
		t.Fatalf("calls = %#v", calls)
	}
}

func TestUnknownConditionalSkipIssuesAreSuppressed(t *testing.T) {
	sources := []struct {
		source string
		want   string
	}{
		{"[IF UNKNOWN]\n[SKIPSTART]\nPRINTL ignored\n[SKIPEND]\n[ENDIF]\n", ""},
		{"[IF UNKNOWN]\n[SKIPSTART]\nPRINTL ignored\n[ENDIF]\n", "ERA036"},
	}
	for _, test := range sources {
		_, candidates := preprocessFixture(test.source, Request{})
		for _, candidate := range candidates {
			if candidate.Code == "ERA201" || candidate.Code == "ERA029" {
				t.Fatalf("source=%q leaked unknown skip candidate=%#v", test.source, candidates)
			}
		}
		if test.want == "" && len(candidates) != 0 || test.want != "" && (len(candidates) != 1 || candidates[0].Code != test.want) {
			t.Fatalf("source=%q candidates=%#v", test.source, candidates)
		}
	}
}

func TestCaseOperandsUseDistinctSourceSpans(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nSELECTCASE VALUE\nCASE 10 TO 1\nCASE IS\t>=\t5\nENDSELECT\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates=%#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[2].Statement)
	if !ok {
		t.Fatal("range statement missing")
	}
	detail, _ := file.IR.StatementDetail(record.Detail)
	clauses := file.IR.CaseClauses(detail.Cases)
	values := file.IR.Operands(clauses[0].Values)
	if len(values) != 2 || file.IR.Text(values[0].Text) != "10" || file.IR.Text(values[1].Text) != "1" || values[0].Text.Offset >= values[1].Text.Offset {
		t.Fatalf("range values=%#v", values)
	}
	record, ok = file.IR.Statement(file.Lines[3].Statement)
	if !ok {
		t.Fatal("comparison statement missing")
	}
	detail, _ = file.IR.StatementDetail(record.Detail)
	clauses = file.IR.CaseClauses(detail.Cases)
	values = file.IR.Operands(clauses[0].Values)
	if len(clauses) != 1 || !clauses[0].Comparison || file.IR.Symbol(clauses[0].Operator) != ">=" || len(values) != 1 || file.IR.Text(values[0].Text) != "5" {
		t.Fatalf("comparison clause=%#v values=%#v", clauses, values)
	}
}

func TestStaticCallOperandsStartAfterDuplicateCommand(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nCALL CALL(1)\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates=%#v", candidates)
	}
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	values := file.IR.Operands(detail.CallArguments)
	if len(values) != 1 || file.IR.Text(values[0].Text) != "1" {
		t.Fatalf("call arguments=%#v", values)
	}
}

func TestExpressionCallsKeepFormattedQuotedSemicolon(t *testing.T) {
	file, candidates := preprocessFixture("@F(ARGS)\nRETURN\n@MAIN\nCALL F, @\"{MISSING(\"a;b\")}\"\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates=%#v", candidates)
	}
	record, _ := file.IR.Statement(file.Lines[3].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "MISSING" || file.IR.Text(calls[0].Text) != `MISSING("a;b")` {
		t.Fatalf("expression calls=%#v", calls)
	}
}

func TestExpressionCallsIgnoreOrdinaryQuotedConditionalText(t *testing.T) {
	file, candidates := preprocessFixture(`@F(ARGS)
RETURN
@MAIN
CALL F, "\@1?{MISSING(\"a;b\")}#no\@"
`, Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates=%#v", candidates)
	}
	record, _ := file.IR.Statement(file.Lines[3].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	for _, call := range file.IR.ExpressionCalls(detail.Calls) {
		if file.IR.Symbol(call.Target) == "MISSING" {
			t.Fatalf("ordinary quoted call was collected: %#v", call)
		}
	}
}
