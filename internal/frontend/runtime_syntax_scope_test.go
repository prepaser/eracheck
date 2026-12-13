package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSyntaxUncertaintyIsLimitedToAffectedStatements(t *testing.T) {
	request := Request{Runtime: RuntimeConfig{Loaded: true, SystemAllowFullSpace: model.TriUnknown, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled}, syntaxPolicyAmbiguous: true, ExpressionPolicies: contracts.ExpressionPolicies()}
	source, _ := preprocessFixture("@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV 1　/　0\nPRINTL ordinary　text\nPRINTV 1/USER_X\nRETURN\n", request)
	if len(source.Lines) != 7 {
		t.Fatalf("lines=%+v", source.Lines)
	}
	for _, i := range []int{0, 1, 2, 4, 5, 6} {
		if source.Lines[i].Ambiguous {
			t.Fatalf("line %d incorrectly ambiguous", i+1)
		}
	}
	if !source.Lines[3].Ambiguous {
		t.Fatal("expression containing full-width whitespace was treated as certain")
	}
	if source.RuntimeSettingSites != 1 || source.PreprocessingSites != 0 {
		t.Fatalf("runtime sites=%d preprocessing sites=%d", source.RuntimeSettingSites, source.PreprocessingSites)
	}
	record, _ := source.IR.Statement(source.Lines[3].Statement)
	if record.Detail != 0 || record.Flags&model.StatementUncertainOperands == 0 {
		t.Fatalf("record=%+v", record)
	}
}

func TestContinuationReplacementUncertaintyIsLimitedToJoinedLines(t *testing.T) {
	request := Request{Runtime: RuntimeConfig{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled}, continuationReplacementAmbiguous: true, ExpressionPolicies: contracts.ExpressionPolicies()}
	source, _ := preprocessFixture("@MAIN\n#DIM USER_X\n{\nUSER_X=\n0\n}\nPRINTV 1/USER_X\nRETURN\n", request)
	var joined, after bool
	for _, line := range source.Lines {
		if line.EndLine > line.Line {
			joined = line.Ambiguous
		}
		if line.Line == 7 {
			after = !line.Ambiguous
		}
	}
	if !joined || !after {
		t.Fatalf("lines=%+v", source.Lines)
	}
	if source.RuntimeSettingSites != 1 || source.PreprocessingSites != 0 {
		t.Fatalf("runtime sites=%d preprocessing sites=%d", source.RuntimeSettingSites, source.PreprocessingSites)
	}
}

func TestAmbiguousMacroDefinitionDoesNotAffectUnrelatedLines(t *testing.T) {
	request := Request{Runtime: RuntimeConfig{Loaded: true, SystemAllowFullSpace: model.TriUnknown, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled}, syntaxPolicyAmbiguous: true, ExpressionPolicies: contracts.ExpressionPolicies()}
	headers := model.SourceFile{ID: 1, Path: "defs.erh", Text: "#DEFINE MAYBE　7\n"}
	body := model.SourceFile{ID: 2, Path: "main.erb", Text: "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV MAYBE\nPRINTV 1/USER_X\nRETURN\n"}
	project, _ := preprocessProject(model.NewProject([]string{headers.Path, body.Path}, []model.SourceFile{headers, body}), request, nil)
	source := project.SourceView()[1]
	var macro, other bool
	for _, line := range source.Lines {
		switch line.Line {
		case 4:
			macro = line.Ambiguous
		case 5:
			other = !line.Ambiguous
		}
	}
	if !macro || !other {
		t.Fatalf("lines=%+v", source.Lines)
	}
	if source.RuntimeSettingSites != 0 || source.PreprocessingSites != 1 {
		t.Fatalf("runtime sites=%d preprocessing sites=%d", source.RuntimeSettingSites, source.PreprocessingSites)
	}
}

func TestAmbiguousFunctionNameRemainsUncertain(t *testing.T) {
	request := Request{Runtime: RuntimeConfig{Loaded: true, SystemAllowFullSpace: model.TriUnknown, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled}, syntaxPolicyAmbiguous: true}
	source, _ := preprocessFixture("@HELLO　\nRETURN\n@MAIN\nCALL HELLO\nRETURN\n", request)
	if len(source.Lines) == 0 || !source.Lines[0].FunctionNameAmbiguous {
		t.Fatalf("function name is not uncertain: %+v", source.Lines)
	}
}
