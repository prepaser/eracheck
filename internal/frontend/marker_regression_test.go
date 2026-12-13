package frontend

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPreprocessSourceAppliesExecutableMarkers(t *testing.T) {
	tests := []struct {
		name   string
		engine string
		debug  bool
		source string
		want   string
	}{
		{name: "bang", engine: "emuera-1824", source: ";!;IF 1 / 0\n", want: "IF 1 / 0"},
		{name: "debug disabled", engine: "emuera-em", source: ";#;IF 1 / 0\n", want: ""},
		{name: "debug enabled", engine: "emuera-em", debug: true, source: ";#;IF 1 / 0\n", want: "IF 1 / 0"},
		{name: "modern only", engine: "emuera-em", source: ";^;IF 1 / 0\n", want: "IF 1 / 0"},
		{name: "legacy ignores modern", engine: "emuera-1824", source: ";^;IF 1 / 0\n", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file := model.SourceFile{ID: 1, Path: mainERB, Text: test.source, Encoding: string(UTF8)}
			builder := model.NewIRBuilder([]string{test.source})
			lines, _, _, candidates, _, _ := preprocessSource(file, test.source, nil, nil, builder, Request{Engine: test.engine, Debug: test.debug}, nil, nil)
			if len(candidates) != 0 {
				t.Fatalf("candidates = %#v", candidates)
			}
			if test.want == "" {
				if len(lines) > 1 || len(lines) == 1 && lines[0].Statement != 0 {
					t.Fatalf("inactive marker lines = %#v", lines)
				}
				return
			}
			if len(lines) != 1 || lines[0].Statement == 0 {
				t.Fatalf("active marker lines = %#v", lines)
			}
			statement, ok := builder.Reader().Statement(lines[0].Statement)
			if !ok || statement.Text.Owned() == false || builder.Reader().Text(statement.Text) != test.want {
				t.Fatalf("statement = %#v, ok=%v, text=%q", statement, ok, builder.Reader().Text(statement.Text))
			}
		})
	}
}

func TestPreprocessSourceKeepsInlineMarkerInRawPrintText(t *testing.T) {
	source := "PRINTL a;!;b\n"
	file := model.SourceFile{ID: 1, Path: mainERB, Text: source, Encoding: string(UTF8)}
	builder := model.NewIRBuilder([]string{source})
	lines, _, _, candidates, _, _ := preprocessSource(file, source, nil, nil, builder, Request{Engine: "emuera-em"}, nil, nil)
	if len(candidates) != 0 || len(lines) != 1 || lines[0].Statement == 0 {
		t.Fatalf("raw print lines=%#v candidates=%#v", lines, candidates)
	}
	statement, ok := builder.Reader().Statement(lines[0].Statement)
	if !ok || builder.Reader().Text(statement.Text) != "PRINTL a;!;b" {
		t.Fatalf("raw print statement=%#v text=%q", statement, builder.Reader().Text(statement.Text))
	}
}

func TestExpressionScannersContinueAfterActiveInlineMarkers(t *testing.T) {
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern, Debug: true}
	for _, source := range []string{"IF 1 ;!; && MISSING()", "IF 1 ;#; && MISSING()"} {
		statement := model.ParseStatementWithPolicy(source, policy)
		calls := statementCallsWithPolicy(statement, model.ExpressionPolicy{Mode: model.ExpressionEvaluationWhole}, true, true, policy)
		if len(calls) != 1 || calls[0].target != "MISSING" {
			t.Fatalf("calls for %q = %#v", source, calls)
		}
	}
}

func TestMacroExpansionContinuesAfterActiveInlineMarkers(t *testing.T) {
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern}
	got, cyclic, changed := ExpandMacrosWithPolicy("IF 0 ;!; || BAD", map[string]string{"BAD": "1 / 0"}, policy)
	if got != "IF 0 ;!; || 1 / 0" || cyclic || !changed {
		t.Fatalf("expansion = %q, cyclic=%v, changed=%v", got, cyclic, changed)
	}
}

func TestMacroDefinitionInlineMarkers(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			marker string
			debug  bool
			valid  bool
		}{
			{";!;", false, true},
			{";#;", true, true},
			{";#;", false, false},
			{";^;", true, false},
		} {
			t.Run(engine+test.marker, func(t *testing.T) {
				sources := []model.SourceFile{
					{ID: 1, Path: macrosERH, Text: "#DEFINE MAC_ZERO (1 " + test.marker + " -1)\n", Encoding: string(UTF8)},
					{ID: 2, Path: mainERB, Text: "@MAIN\nIF 1 / MAC_ZERO\nENDIF\n", Encoding: string(UTF8)},
				}
				project := model.NewProject([]string{macrosERH, mainERB}, sources)
				project, candidates := preprocessProject(project, Request{Engine: engine, Debug: test.debug}, nil)
				if test.valid {
					if len(candidates) != 0 {
						t.Fatalf("valid marker: %#v", candidates)
					}
					file := project.SourceView()[1]
					if got := file.StatementAt(file.Lines[1].Statement).Operands; got != "1 / (1     -1)" {
						t.Fatalf("expanded operand = %q", got)
					}
				} else if len(candidates) != 1 || candidates[0].Code != "ERA135" {
					t.Fatalf("comment marker: %#v", candidates)
				}
			})
		}
	}
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern}
	if _, value, ok := MacroDeclarationWithPolicy(`#DEFINE TEXT "a ;!; b"`, policy); !ok || value != `"a ;!; b"` {
		t.Fatalf("quoted marker = %q, %t", value, ok)
	}
}

func TestPreprocessSourceMarkersSurviveContinuationAndQuotes(t *testing.T) {
	source := "{\n;!;IF 1 / 0\n}\nPRINT \";!;literal\"\n"
	file := model.SourceFile{ID: 1, Path: mainERB, Text: source, Encoding: string(UTF8)}
	builder := model.NewIRBuilder([]string{source})
	lines, _, _, candidates, _, _ := preprocessSource(file, source, nil, nil, builder, Request{Engine: "emuera-em"}, nil, nil)
	if len(candidates) != 0 || len(lines) != 2 {
		t.Fatalf("lines=%#v candidates=%#v", lines, candidates)
	}
	statement, ok := builder.Reader().Statement(lines[0].Statement)
	if !ok || builder.Reader().Text(statement.Text) != "IF 1 / 0" {
		t.Fatalf("continuation statement = %#v, text=%q", statement, builder.Reader().Text(statement.Text))
	}
	quoted, ok := builder.Reader().Statement(lines[1].Statement)
	if !ok || builder.Reader().Text(quoted.Text) != `PRINT ";!;literal"` {
		t.Fatalf("quoted statement = %#v, text=%q", quoted, builder.Reader().Text(quoted.Text))
	}
}

func TestCommonModernOnlyMarkerIsAmbiguous(t *testing.T) {
	source := "@MAIN\n;^;IF 1 / 0\nRETURN\n"
	file := model.SourceFile{ID: 1, Path: mainERB, Text: source, Encoding: string(UTF8)}
	builder := model.NewIRBuilder([]string{source})
	lines, _, _, candidates, _, _ := preprocessSource(file, source, nil, nil, builder, Request{Engine: "common"}, nil, nil)
	if len(candidates) != 0 || len(lines) != 2 || lines[0].Line != 1 || lines[1].Line != 3 || !lines[0].Ambiguous || !lines[1].Ambiguous {
		t.Fatalf("common marker = lines %#v candidates %#v", lines, candidates)
	}
}

func TestMarkedContinuationStarterRetainsNativeValidation(t *testing.T) {
	policy := model.SyntaxPolicy{AllowFullWidthSpace: true, Markers: model.SourceMarkersModern}
	lines, candidates := LogicalLinesWithReplacementPolicy("main.erb", ";!;{\nA\n}\n", " ", policy)
	if len(lines) != 1 || len(candidates) != 2 || candidates[0].Code != "ERA159" || candidates[0].At.Line != 1 {
		t.Fatalf("marked continuation starter lines=%#v candidates=%#v", lines, candidates)
	}
}

func TestCommonMarkerAmbiguityMarksModernVariableSizeFallback(t *testing.T) {
	reader := newCSVSourceReader("common")
	reader.fullSpace = model.TriEnabled
	reader.replacement = " "
	markAmbiguousVariableSizesWithReader(";^;COUNT,4\n", reader)
	if !reader.ambiguousVariableSizes["COUNT"] {
		t.Fatalf("ambiguous variable sizes = %#v", reader.ambiguousVariableSizes)
	}
}

func TestERDReaderCarriesDebugMarkerPolicy(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "VALUES.ERD"), ";#;0,Debug\n")
	withoutDebug := loadERDNameTablesWithSearchAndExcludesAndReplacementDebug(root, true, false, nil, model.TriEnabled, " ", true, false, false, nil, "emuera-em")
	if table, ok := withoutDebug.TableUnqualified("VALUES"); ok && len(table.Indices) != 0 {
		t.Fatal("debug-disabled ERD marker was accepted")
	}
	withDebug := loadERDNameTablesWithSearchAndExcludesAndReplacementDebug(root, true, false, nil, model.TriEnabled, " ", true, false, true, nil, "emuera-em")
	if table, ok := withDebug.TableUnqualified("VALUES"); !ok || table.Indices[0] != "Debug" {
		t.Fatalf("debug-enabled ERD table = %#v, ok=%v", table, ok)
	}
}
