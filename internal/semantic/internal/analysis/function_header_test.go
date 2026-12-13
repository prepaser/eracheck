package analysis

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestParseFunctionHeader(t *testing.T) {
	tests := []struct {
		line       string
		signature  bool
		parameters int
		error      string
	}{
		{"@MAIN", false, 0, ""},
		{"@MAIN()", true, 0, ""},
		{"@MAIN, ARG, ARGS", true, 2, ""},
		{"@MAIN(ARG:0, ARGS: 1='x')", true, 2, ""},
		{"@MAIN(ARG=@\"%FUNC(1, 2)%\", ARGS=\"a,b\")", true, 2, ""},
		{"@MAIN[]", false, 0, "function subname list cannot be empty"},
		{"@MAIN[A,,B]", false, 0, "function subname cannot be omitted"},
		{"@MAIN(ARG) trailing", false, 0, "unexpected source after function argument list"},
	}
	for _, test := range tests {
		t.Run(test.line, func(t *testing.T) {
			header := model.ParseFunctionHeader(test.line)
			if header.HasSignature != test.signature || len(header.Parameters) != test.parameters || header.Error != test.error {
				t.Fatalf("got %+v", header)
			}
		})
	}
}

func TestParseFunctionHeaderParameters(t *testing.T) {
	header := model.ParseFunctionHeader("@MAIN(ARG:0, ARGS='x', LOCAL=1)")
	if header.Error != "" || len(header.Parameters) != 3 {
		t.Fatalf("got %+v", header)
	}
	if p := header.Parameters[0]; p.Name != "ARG" || !p.Assignable || !p.Optional || p.String {
		t.Fatalf("ARG: %+v", p)
	}
	if p := header.Parameters[1]; p.Name != "ARGS" || !p.String || !p.Optional || p.Default != "'x'" {
		t.Fatalf("ARGS: %+v", p)
	}
	if p := header.Parameters[2]; p.Name != "LOCAL" || !p.Assignable || !p.Optional || p.Default != "1" {
		t.Fatalf("LOCAL: %+v", p)
	}
}

func TestFunctionSubnamesRejectNonemptyLists(t *testing.T) {
	for _, test := range []struct {
		name, source string
		wantIssue    bool
	}{
		{name: "mutable private", source: "@F[USER_A]\n#DIM USER_A\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "mutable formal", source: "@F[ARG:0]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "private constant", source: "@F[USER_A]\n#DIM CONST USER_A = 1\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "unresolved extension", source: "@F[UNKNOWN]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "constant arithmetic fault", source: "@F[1/0]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "builtin arity fault", source: "@F[ABS(1, 2)]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "valid builtin", source: "@F[ABS(1)]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "selected constant branch still restructures all arms", source: "@F[0 ? ARG:0 # 1]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "nonfoldable builtin", source: "@F[RAND:2]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"})
			gotIssue := false
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "function subname") {
					gotIssue = true
				}
			}
			if gotIssue != test.wantIssue {
				t.Fatalf("subname diagnostics = %#v", result.Candidates)
			}
		})
	}
}

func TestFunctionParameterRankMatchesDestination(t *testing.T) {
	root := t.TempDir()
	source := "@BAD(A:0:0)\n#DIM A\nRETURN\n@GOOD(A:0)\n#DIM A\nRETURN\n@ARG_BAD(ARG:A:0)\n#DIM CONST A = 1\nRETURN\n@MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"})
	var rankIssues []model.DiagnosticCandidate
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "rank") {
			rankIssues = append(rankIssues, candidate)
		}
	}
	if len(rankIssues) != 2 {
		t.Fatalf("rank diagnostics = %#v; all=%#v", rankIssues, result.Candidates)
	}
}

func TestFunctionSubnamesRejectListsUnderFunctionPolicies(t *testing.T) {
	for _, test := range []struct {
		name, source, config string
		builtins             map[string]bool
		wantIssue            bool
	}{
		{name: "case-sensitive builtin spelling", source: "@F[abs(1)]\nRETURN\n@MAIN\nRETURN\n", config: "Ignore case:NO\nDo not ignore case for functions and attributes:YES\n", wantIssue: true},
		{name: "unknown condition branch", source: "@F[UNKNOWN ? ARG:0 # 1]\nRETURN\n@MAIN\nRETURN\n", wantIssue: true},
		{name: "custom builtin", source: "@F[CUSTOM(1)]\nRETURN\n@MAIN\nRETURN\n", builtins: map[string]bool{"CUSTOM": true}, wantIssue: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.config != "" {
				if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(test.config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em", Builtins: test.builtins})
			gotIssue := false
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "function subname") {
					gotIssue = true
				}
			}
			if gotIssue != test.wantIssue {
				t.Fatalf("subname diagnostics = %#v", result.Candidates)
			}
		})
	}
}

func FuzzParseFunctionHeaderNoPanic(f *testing.F) {
	for _, seed := range []string{
		"@MAIN", "@MAIN(ARG=1)", "@MAIN[A,B](ARGS=\"x,y\")", "@MAIN(", "\xff@MAIN(ARG)",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		header := model.ParseFunctionHeader(source)
		if len(header.Parameters) > len(source)+1 {
			t.Fatalf("impossible parameter count: %d for %q", len(header.Parameters), source)
		}
	})
}

func TestFunctionHeaderChecksDuplicateParametersWithUnknownFunctionCase(t *testing.T) {
	root := t.TempDir()
	source := "@F(X, x)\n#DIM X\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root,
		Runtime: model.RuntimeSettings{
			Loaded: true, IgnoreCase: model.TriEnabled,
			CompatiFunctionNoignoreCase: model.TriUnknown,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA175" && candidate.At.Line == 1 {
			return
		}
	}
	t.Fatalf("missing duplicate-parameter diagnostic: %#v", result.Candidates)
}

func TestFunctionHeaderDuplicateUsesPrivateConstants(t *testing.T) {
	root := t.TempDir()
	source := "@F(ARG:ONE, ARG:1)\n#DIM CONST ONE = 1\nRETURN\n@MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA175" && candidate.At.Line == 1 {
			return
		}
	}
	t.Fatalf("missing duplicate private constant diagnostic: %#v", result.Candidates)
}

func TestFunctionHeaderDuplicateUsesMappedStringIndices(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(FLAG:\"ONE\", FLAG:0)\n#DIM FLAG,3\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "FLAG.csv"), []byte("0,ONE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA175" && candidate.At.Line == 1 {
			return
		}
	}
	t.Fatalf("missing duplicate mapped-index diagnostic: %#v", result.Candidates)
}

func TestFunctionHeaderDuplicateFoldsConstantArrayExpression(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(ARG:(ITEMPRICE:\"ONE\"), ARG:ITEMPRICE:0)\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "ITEM.csv"), []byte("0,ONE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"}).Candidates {
		if candidate.Code == "ERA175" && candidate.At.Line == 1 {
			return
		}
	}
	t.Fatalf("constant array duplicate was not folded")
}

func TestFunctionHeaderRejectsEmueraCustomCSVAlias(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM TABLE,2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(TABLE:\"ALIAS\")\nRETURN\n@G(TABLE:\"ONE\")\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "TABLE.csv"), []byte("0,ONE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "TABLE.als"), []byte("0,ALIAS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", Runtime: model.RuntimeSettings{UseERD: model.TriEnabled},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, candidate := range Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelLight, Engine: "emuera-em"}).Candidates {
		if candidate.Code == "ERA176" {
			lines = append(lines, int(candidate.At.Line))
		}
	}
	if len(lines) != 1 || lines[0] != 1 {
		t.Fatalf("keyword diagnostics = %v; want only the alias at line 1", lines)
	}
}

func TestFunctionHeaderAnalysisDoesNotMutateProjectHeader(t *testing.T) {
	root := t.TempDir()
	source := "@F(USER_X)\n#DIMS USER_X, 2\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	projectSource := loaded.Project.SourceView()[0]
	record, ok := projectSource.IR.Statement(projectSource.Lines[0].Statement)
	if !ok {
		t.Fatal("missing function statement")
	}
	detail, ok := projectSource.IR.StatementDetail(record.Detail)
	if !ok {
		t.Fatal("missing function detail")
	}
	before, ok := projectSource.IR.FunctionHeader(detail.Function)
	if !ok {
		t.Fatal("missing function header")
	}
	before.Parameters = append([]model.FunctionParameter(nil), before.Parameters...)
	for index := range before.Parameters {
		before.Parameters[index].Dimensions = append([]int(nil), before.Parameters[index].Dimensions...)
	}
	result := Analyze(loaded.Project, model.Config{})
	after, ok := projectSource.IR.FunctionHeader(detail.Function)
	if !ok || !reflect.DeepEqual(before, after) {
		t.Fatalf("project header mutated: before=%+v after=%+v", before, after)
	}
	if len(result.Functions) == 0 || len(result.Functions[0].Header.Parameters) != 1 ||
		!result.Functions[0].Header.Parameters[0].String || !result.Functions[0].Header.Parameters[0].Private ||
		!result.Functions[0].Header.Parameters[0].TypeKnown ||
		!reflect.DeepEqual(result.Functions[0].Header.Parameters[0].Dimensions, []int{2}) {
		t.Fatalf("analysis did not retain parameter declaration: %#v", result.Functions)
	}
}

func TestUnknownFunctionCasePreservesDuplicateArgumentPositions(t *testing.T) {
	parameters := definiteDuplicateParameters([]model.FunctionParameter{
		{Term: "ARG:VALUE()"}, {Term: "X"}, {Term: "X"},
	})
	issues := contracts.CheckDuplicateFunctionParameters(model.Location{}, parameters)
	if len(issues) != 1 || issues[0].Message != "function argument 3 duplicates argument 2" {
		t.Fatalf("duplicate positions changed: %+v", issues)
	}
}
