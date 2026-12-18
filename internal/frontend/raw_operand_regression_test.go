package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawPrintOperandSourceSpan(t *testing.T) {
	for _, test := range []struct {
		source, text, operand string
		start                 uint32
	}{
		{"PRINT ;literal", "PRINT ;literal", ";literal", 6},
		{"  PRINTL \t;literal", "PRINTL \t;literal", ";literal", 8},
		{"PRINT PRINT", "PRINT PRINT", "PRINT", 6},
		{"[IF FEATURE]", "[IF FEATURE]", "FEATURE", 4},
	} {
		file, _ := preprocessFixture("@MAIN\n"+test.source+"\n", Request{})
		if len(file.Lines) != 2 {
			t.Fatalf("source=%q lines=%#v", test.source, file.Lines)
		}
		record, ok := file.IR.Statement(file.Lines[1].Statement)
		got := file.StatementAt(file.Lines[1].Statement)
		if !ok || got.Text != test.text || got.Operands != test.operand || got.OperandStart != test.start ||
			record.OperandStart != test.start || record.OperandLen != uint32(len(test.operand)) ||
			file.IR.Text(record.Text)[record.OperandStart:record.OperandStart+record.OperandLen] != test.operand {
			t.Fatalf("source=%q: got=%+v record=%+v", test.source, got, record)
		}
	}
}

func TestRawOutputIsNotAnAssignment(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nPRINTL x=---y\nPRINTL 'x'=one\nPRINTVALUE=0\nPRINTTEXT '= TOSTR(1)\n", Request{})
	for i, line := range file.Lines[1:] {
		record, _ := file.IR.Statement(line.Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		want := i >= 2
		if got := detail.Assignment != 0; got != want {
			t.Fatalf("line=%d assignment=%v want=%v", i+2, got, want)
		}
	}
}

func TestFullWidthSpaceUsesPrintEvaluationPolicy(t *testing.T) {
	request := Request{
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled,
			CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled},
		ExpressionPolicies: map[string]model.ExpressionPolicy{
			"PRINTL":    {Mode: model.ExpressionEvaluationNone},
			"PRINTV":    {Mode: model.ExpressionEvaluationTopLevel},
			"PRINTFORM": {Mode: model.ExpressionEvaluationFormatted},
		},
	}
	for _, test := range []struct {
		source  string
		invalid bool
	}{
		{"PRINTL foo　bar", false},
		{"PRINTL foo　= bar", false},
		{"PRINTL 'x'=one　'y'=two", false},
		{`PRINTL %F(　1)%`, false},
		{"PRINTV 1　+　2", true},
		{"PRINTFORM foo　bar %1 + 2%", false},
		{"PRINTFORM foo　= {1}", false},
		{"PRINTFORM foo　bar %1　+　2%", true},
	} {
		file, candidates := preprocessFixture("@MAIN\n"+test.source+"\n", request)
		record, _ := file.IR.Statement(file.Lines[1].Statement)
		invalid := record.Flags&model.StatementSyntaxInvalid != 0
		want := 0
		if test.invalid {
			want = 1
		}
		if invalid != test.invalid || len(candidates) != want {
			t.Fatalf("source=%q invalid=%v candidates=%+v", test.source, invalid, candidates)
		}
	}
}

func TestFullWidthSpaceInIgnoredEndifArgument(t *testing.T) {
	request := Request{Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled}}
	for _, test := range []struct {
		source  string
		invalid bool
	}{
		{"IF 1\nENDIF 　\n", false},
		{"IF 1\nENDIF 　IGNORED\n", false},
		{"IF 1　+2\nENDIF\n", true},
		{"IF 1\nENDIF　\n", true},
	} {
		_, candidates := preprocessFixture("@MAIN\n"+test.source, request)
		var invalid bool
		for _, candidate := range candidates {
			invalid = invalid || candidate.Code == "ERA159"
		}
		if invalid != test.invalid {
			t.Fatalf("source=%q invalid=%v candidates=%+v", test.source, invalid, candidates)
		}
	}
}

func TestFullWidthSpaceInKnownStringAssignmentLiteral(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			header := model.SourceFile{ID: 1, Path: "vars.erh", Text: "#DIMS TEXT\n", Encoding: string(UTF8)}
			body := model.SourceFile{ID: 2, Path: "main.erb", Text: "@MAIN\nTEXT = literal　\nRETURN\n", Encoding: string(UTF8)}
			project, candidates := preprocessProject(model.NewProject([]string{header.Path, body.Path}, []model.SourceFile{header, body}), Request{
				Engine: engine,
				Runtime: model.RuntimeSettings{Engine: engine, Loaded: true, IgnoreCase: model.TriEnabled,
					CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled},
			}, nil)
			if len(candidates) != 0 || len(project.SourceView()[1].Lines) != 3 {
				t.Fatalf("string literal assignment candidates=%#v lines=%#v", candidates, project.SourceView()[1].Lines)
			}
		})
	}
}

func TestFullWidthSpaceAssignmentControlsRemainStrict(t *testing.T) {
	request := Request{Runtime: model.RuntimeSettings{Engine: "emuera-em", Loaded: true,
		IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled,
		SystemAllowFullSpace: model.TriDisabled}}
	for _, test := range []struct {
		name, source string
		invalid      bool
	}{
		{name: "selector", source: "@MAIN\n#DIMS TEXT, 2\nTEXT:　0 = value\nRETURN\n", invalid: true},
		{name: "formatted expression", source: "@MAIN\n#DIMS TEXT\nTEXT = %TOSTR(1　+ 2)%\nRETURN\n", invalid: true},
		{name: "explicit string expression", source: "@MAIN\n#DIMS TEXT\nTEXT '= TOSTR(1　+ 2)\nRETURN\n", invalid: true},
		{name: "shift expression", source: "@MAIN\n#DIM VALUE\nVALUE <<= 1　+ 2\nRETURN\n", invalid: true},
		{name: "quoted numeric argument", source: "@MAIN\nFLAG = STRLENS(\"a%　b%\")\nRETURN\n", invalid: false},
		{name: "nested quoted formatted argument", source: "@MAIN\nTEXT = @\"%STRLENS(\"a%　b%\")%\"\nRETURN\n", invalid: false},
		{name: "unknown target", source: "@MAIN\nUNKNOWN = literal　\nRETURN\n", invalid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, candidates := preprocessFixture(test.source, request)
			if test.invalid && (len(candidates) != 1 || candidates[0].Code != "ERA159") || !test.invalid && len(candidates) != 0 {
				t.Fatalf("source=%q candidates=%#v", test.source, candidates)
			}
		})
	}
}
