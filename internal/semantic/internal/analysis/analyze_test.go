package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

const (
	semanticTestFile    = "main.erb"
	semanticGlobalsFile = "globals.erh"
	testCalls           = "calls = %#v"
	testJumps           = "jumps = %#v"
	testCodes           = "codes = %v, want %v"
)

func TestAnalyzeOwnsFunctionsDeclarationsAndStaticReferences(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, semanticTestFile)
	if err := os.WriteFile(path, []byte("@MAIN(A, REF B)\n#DIM USER_LOCAL, 2\nCALL SUB, A\nGOTO DONE\n$DONE\n@SUB(X)\n#DIM GLOBAL G, 3\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(result.Project, model.Config{Defines: map[string]bool{}})
	if len(got.Functions) != 2 || got.Functions[0].Name != "MAIN" || got.Functions[1].Name != "SUB" {
		t.Fatalf("functions = %#v", got.Functions)
	}
	if len(got.Variables) != 4 {
		t.Fatalf("variables = %#v", got.Variables)
	}
	for _, variable := range got.Variables {
		if variable.Name == "G" {
			t.Fatalf("invalid global declaration was published: %#v", got.Variables)
		}
	}
	if len(got.Calls) != 1 || !got.Calls[0].TargetDefined || got.Calls[0].ParameterCount != 1 {
		t.Fatalf(testCalls, got.Calls)
	}
	if len(got.Jumps) != 1 || !got.Jumps[0].Known {
		t.Fatalf(testJumps, got.Jumps)
	}
}

func TestInvalidDeclarationDoesNotChangeParameterFacts(t *testing.T) {
	root := t.TempDir()
	source := "@TARGET(ARG)\n#DIMS ARG, 0\nRETURN\n@MAIN\nCALL TARGET, 1\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA154" {
			t.Fatalf("invalid declaration changed parameter type: %#v", result.Candidates)
		}
	}
	if len(result.Functions) == 0 || len(result.Functions[0].Header.Parameters) != 1 || result.Functions[0].Header.Parameters[0].String {
		t.Fatalf("parameter facts = %#v", result.Functions)
	}
}

func TestInvalidDeclarationDoesNotContaminateLaterDeclaration(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUE, 0\n#DIM VALUE, 2\nVALUE = 1\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	var value model.VariableSymbol
	found := false
	for _, symbol := range result.Variables {
		if symbol.Function == "MAIN" && symbol.Name == "VALUE" {
			value, found = symbol, true
			break
		}
	}
	if !found || value.Count != 1 || len(result.Declarations) != 2 || result.Declarations[0].Valid == true || !result.Declarations[1].Valid {
		t.Fatalf("invalid declaration contaminated later binding: variables=%#v declarations=%#v", result.Variables, result.Declarations)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA130" {
			t.Fatalf("invalid declaration produced duplicate warning: %#v", result.Candidates)
		}
	}
}

func TestTrailingInitializerCommaInfersOneElement(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUE = 1,\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	if len(result.Variables) != 1 || len(result.Variables[0].Dimensions) != 1 || result.Variables[0].Dimensions[0] != 1 {
		t.Fatalf("trailing comma dimensions = %#v", result.Variables)
	}
}

func TestQualifiedLocalArgumentsUseRemoteDeclarations(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL NUM, LOCAL@OTHER\nCALL TEXT, LOCALS@OTHER\nCALL NUM, ARG@OTHER\nCALL TEXT, ARGS@OTHER\nCALL REF_TARGET, LOCAL@OTHER\n@NUM(ARG)\n@TEXT(USER_TEXT)\n#DIMS USER_TEXT\n@REF_TARGET(OUT)\n#DIM REF OUT,\n@OTHER\n#LOCALSIZE 2\n#LOCALSSIZE 3\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA154" || candidate.Code == "ERA156" {
			t.Fatalf("qualified local argument was not typed: %#v", result.Candidates)
		}
	}
	if len(result.Calls) != 5 {
		t.Fatalf("calls = %#v", result.Calls)
	}
	local, stringLocal := result.Calls[0].Arguments[0], result.Calls[1].Arguments[0]
	integerArgument, stringArgument := result.Calls[2].Arguments[0], result.Calls[3].Arguments[0]
	refLocal := result.Calls[4].Arguments[0]
	assertQualifiedArgument(t, local, "LOCAL@OTHER", false, 2)
	assertQualifiedArgument(t, stringLocal, "LOCALS@OTHER", true, 3)
	assertQualifiedArgument(t, integerArgument, "ARG@OTHER", false, 0)
	assertQualifiedArgument(t, stringArgument, "ARGS@OTHER", true, 0)
	assertQualifiedArgument(t, refLocal, "REF LOCAL@OTHER", false, 2)
}

func TestQualifiedLocalOwnerUsesFunctionPolicy(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
	}{
		{
			name:   "string",
			source: "@Other\n#LOCALSSIZE 2\nRETURN\n@TARGET(ARG)\nRETURN\n@MAIN\nCALL TARGET, LOCALS@Other\n",
			code:   "ERA154",
		},
		{
			name:   "rank",
			source: "@Other\n#LOCALSIZE 2\nRETURN\n@TARGET(OUT)\n#DIM REF OUT,0,0\nRETURN\n@MAIN\nCALL TARGET, LOCAL@Other\n",
			code:   "ERA172",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			facts := loaded.Project.LoaderFacts()
			facts.Runtime = model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriUnknown}
			loaded.Project = loaded.Project.WithLoaderFacts(facts)
			result := Analyze(loaded.Project, model.Config{World: "closed"})
			for _, candidate := range result.Candidates {
				if candidate.Code == test.code {
					return
				}
			}
			t.Fatalf("missing %s for qualified local with unknown function policy: %#v", test.code, result.Candidates)
		})
	}
}

func assertQualifiedArgument(t *testing.T, argument model.Argument, name string, stringValue bool, size int) {
	t.Helper()
	dimensions := argument.Declaration.Dimensions
	if !argument.Local || !argument.Declared || argument.Declaration.String != stringValue || len(dimensions) != 1 || size > 0 && dimensions[0] != size {
		t.Fatalf("%s argument = %#v", name, argument)
	}
}

func TestEmptyCallAndGotoDoNotCreateUndefinedReferences(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL\nGOTO\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA100" || candidate.Code == "ERA101" {
			t.Fatalf("empty target created undefined reference: %#v", result.Candidates)
		}
	}
}

func TestUnicodeControlBoundaryMatchesRuntime(t *testing.T) {
	for _, test := range []struct {
		name        string
		value       string
		wantWarning bool
	}{
		{"below boundary", "30", true},
		{"boundary", "31", false},
		{"above boundary", "32", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nPRINTV UNICODE(" + test.value + ")\n"
			if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, ExpressionPolicies: contracts.ExpressionPolicies()})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{})
			gotWarning := false
			for _, diagnostic := range result.RuntimeChecks {
				if diagnostic.Candidate.Code == "ERA196" {
					gotWarning = true
					break
				}
			}
			if gotWarning != test.wantWarning {
				t.Fatalf("UNICODE(%s) warning = %t, want %t: %#v", test.value, gotWarning, test.wantWarning, result.RuntimeChecks)
			}
		})
	}
}

func TestAnalyzeCaseSensitiveRuntimeKeepsFunctionAndVariableNamesDistinct(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\n#DIM F\n#DIMS f\nF = 1\nf = \"x\"\nCALL F\nCALL f\n@F(X,x)\n#DIM X\n#DIMS x\nRETURN\n@f\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	if loaded.Project.LoaderFacts().Runtime.IgnoreCase != model.TriDisabled {
		t.Fatalf("runtime settings = %#v", loaded.Project.LoaderFacts().Runtime)
	}
	if len(result.Functions) != 3 || result.Functions[1].Name != "F" || result.Functions[2].Name != "f" {
		t.Fatalf("functions = %#v", result.Functions)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA130" || candidate.Code == "ERA100" || candidate.Code == "ERA175" {
			t.Fatalf("case-sensitive names collided: %#v", candidate)
		}
	}
	if len(result.Calls) != 2 || !result.Calls[0].TargetDefined || !result.Calls[1].TargetDefined {
		t.Fatalf("calls = %#v", result.Calls)
	}
}

func TestAnalyzeRetainsTypedExpressionReferences(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nIF FIRST(VALUE:0) && SECOND(2)\nENDIF\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	if len(got.Expressions) != 2 || got.Expressions[0].Target != "FIRST" || got.Expressions[1].Target != "SECOND" ||
		!got.Expressions[0].Flow || !got.Expressions[1].Flow ||
		got.Expressions[0].Arguments[0].Actual.Kind != model.ActualElement ||
		!got.Expressions[1].Arguments[0].ValueKnown || got.Expressions[1].Arguments[0].ValueString {
		t.Fatalf("expressions = %#v", got.Expressions)
	}
}

func TestAnalyzeOwnsCallEventContextReferences(t *testing.T) {
	root := t.TempDir()
	source := "@EVENTFIRST\nCALLEVENT EVENTSHOP\n@HELPER\nCALLEVENT EVENTSHOP\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if len(result.EventCalls) != 1 || result.EventCalls[0].Owner != "HELPER" || result.EventCalls[0].At.Line != 4 {
		t.Fatalf("event calls = %#v", result.EventCalls)
	}
	found := false
	for _, candidate := range result.Candidates {
		found = found || candidate.Code == "ERA156" && candidate.At.Line == 2
	}
	if !found {
		t.Fatalf("candidates = %#v", result.Candidates)
	}
}

func TestAnalyzeOwnsRawAndRowMethodContracts(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM N\n#DIMS TEXTS, 2\n#DIM VALUES, 2\nPRINTFORM {GETCONFIG(1)}\nN = DT_ROW_ADD(\"db\", TEXTS, VALUES, 0)\nN = DT_ROW_SET(\"db\")\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Engine: "emuera-em", Defines: map[string]bool{}, Builtins: map[string]bool{"GETCONFIG": true, "DT_ROW_ADD": true, "DT_ROW_SET": true}})
	codes := map[string]int{}
	for _, candidate := range got.Candidates {
		codes[candidate.Code]++
	}
	if codes["ERA178"] != 2 {
		t.Fatalf("candidates = %#v", got.Candidates)
	}
}

func TestAnalyzeFreezesDeclarationBindings(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST SIZE = 2\n#DIM TABLE, 2 + 1\n#LOCALSSIZE 4\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	if len(got.Declarations) != 3 {
		t.Fatalf("declarations = %#v", got.Declarations)
	}
	want := map[string]struct {
		dimension int
		constant  bool
		value     int
		string    bool
	}{
		"SIZE": {1, true, 2, false}, "TABLE": {3, false, 0, false}, "LOCALS": {4, false, 0, true},
	}
	for _, declaration := range got.Declarations {
		if declaration.Variable < 0 || int(declaration.Variable) >= len(got.Variables) {
			t.Fatalf("unbound declaration = %#v", declaration)
		}
		variable := got.Variables[declaration.Variable]
		expected := want[variable.Name]
		if len(variable.Dimensions) != 1 || variable.Dimensions[0] != expected.dimension ||
			variable.Constant != expected.constant || variable.ConstValue != expected.value ||
			variable.ConstKnown != expected.constant || variable.String != expected.string {
			t.Fatalf("variable = %#v, expected = %#v", variable, expected)
		}
	}
}

func TestAnalyzeRetainsNumericScalarConstEvidence(t *testing.T) {
	root := t.TempDir()
	header := "#DIM CONST GLOBAL_OFF\n#DIM CONST GLOBAL_ON = 1\n#DIM CONST GLOBAL_DUP = 2\n#DIM CONST GLOBAL_DUP = 3\n"
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\n#DIM CONST LOCAL_OFF\n#DIM CONST LOCAL_ON = GLOBAL_ON + 1\n#DIM CONST LOCAL_DUP = 3\n#DIM CONST LOCAL_DUP = 4\n#DIM CONST LOCAL_ARRAY, 1 = 5\n@OTHER\n#DIM CONST LOCAL_ON = -2\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})

	globals, variables := indexedConstEvidence(got)
	assertGlobalConstEvidence(t, globals)
	assertLocalConstEvidence(t, variables)
}

func indexedConstEvidence(got model.SemanticResult) (map[string]model.GlobalSymbol, map[string]model.VariableSymbol) {
	globals := map[string]model.GlobalSymbol{}
	for _, symbol := range got.Globals {
		globals[symbol.Name] = symbol
	}
	variables := map[string]model.VariableSymbol{}
	for _, symbol := range got.Variables {
		variables[symbol.Function+":"+symbol.Name] = symbol
	}
	return globals, variables
}

func assertGlobalConstEvidence(t *testing.T, globals map[string]model.GlobalSymbol) {
	t.Helper()
	if _, exists := globals["GLOBAL_OFF"]; exists {
		t.Fatalf("invalid GLOBAL_OFF was published: %#v", globals["GLOBAL_OFF"])
	}
	if symbol := globals["GLOBAL_DUP"]; symbol.Count != 1 || !symbol.ConstKnown || symbol.ConstValue != 2 || len(symbol.Evidence) != 1 || symbol.Evidence[0].At.Line != 3 {
		t.Fatalf("GLOBAL_DUP = %#v", symbol)
	}
}

func assertLocalConstEvidence(t *testing.T, variables map[string]model.VariableSymbol) {
	t.Helper()
	if _, exists := variables["MAIN:LOCAL_OFF"]; exists {
		t.Fatalf("invalid LOCAL_OFF was published: %#v", variables["MAIN:LOCAL_OFF"])
	}
	if symbol := variables["MAIN:LOCAL_ON"]; !symbol.ConstKnown || symbol.ConstValue != 2 ||
		len(symbol.Evidence) != 1 || symbol.Evidence[0].At.Line != 3 {
		t.Fatalf("MAIN:LOCAL_ON = %#v", symbol)
	}
	if symbol := variables["MAIN:LOCAL_DUP"]; symbol.Count != 2 || len(symbol.Evidence) != 2 ||
		symbol.Evidence[1].At.Line != 5 || symbol.Evidence[1].Source != "#DIM CONST LOCAL_DUP = 4" {
		t.Fatalf("MAIN:LOCAL_DUP = %#v", symbol)
	}
	if symbol := variables["MAIN:LOCAL_ARRAY"]; len(symbol.Evidence) != 0 {
		t.Fatalf("MAIN:LOCAL_ARRAY = %#v", symbol)
	}
	if symbol := variables["OTHER:LOCAL_ON"]; symbol.Function != "OTHER" || symbol.Count != 1 ||
		!symbol.ConstKnown || symbol.ConstValue != -2 || len(symbol.Evidence) != 1 {
		t.Fatalf("OTHER:LOCAL_ON = %#v", symbol)
	}
}

func TestAnalyzeKeepsCharaDataStorageNames(t *testing.T) {
	root := t.TempDir()
	source := "#DIM CHARADATA SCORE, 2\n#DIMS CHARADATA LABEL\n"
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{})
	if len(got.Globals) != 2 || got.Globals[0].Name != "SCORE" || got.Globals[1].Name != "LABEL" {
		t.Fatalf("globals = %#v", got.Globals)
	}
	if got.Globals[0].Known || got.Globals[1].Known {
		t.Fatalf("CHARADATA dimensions were treated as ordinary arrays: %#v", got.Globals)
	}
}

func TestAnalyzeResolvesConstantFormJumps(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nGOTOFORM LABEL_{2}\n$LABEL_2\nTRYGOTOFORM MISSING_{1}\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	if len(got.Jumps) != 2 || got.Jumps[0].Target != "LABEL_2" || !got.Jumps[0].Known ||
		got.Jumps[1].Target != "MISSING_1" || !got.Jumps[1].Optional || got.Jumps[1].Known {
		t.Fatalf(testJumps, got.Jumps)
	}
}

func TestAnalyzeOwnsLocalLabelDiagnostics(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, semanticTestFile)
	source := "$OUTSIDE\n@EVENTFIRST\n$1BAD EXTRA\n$1BAD\n@EVENTFIRST\n$1BAD\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(result.Project, model.Config{Defines: map[string]bool{}})
	codes := make([]string, len(got.Candidates))
	for i, candidate := range got.Candidates {
		codes[i] = candidate.Code
	}
	want := []string{"ERA011", "ERA055", "ERA183", "ERA055", "ERA012", "ERA055"}
	if len(codes) != len(want) {
		t.Fatalf(testCodes, codes, want)
	}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf(testCodes, codes, want)
		}
	}
}

func TestAnalyzeOwnsDuplicateOnlyEventDiagnostic(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, semanticTestFile)
	if err := os.WriteFile(path, []byte("@EVENTFIRST\n#ONLY\n@EVENTFIRST\n#ONLY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root, Defines: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(result.Project, model.Config{Defines: map[string]bool{}})
	count := 0
	for _, candidate := range got.Candidates {
		if candidate.Code == "ERA188" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("ERA188 count = %d, candidates = %#v", count, got.Candidates)
	}
}

func TestAnalyzeClassifiesStaticRefArguments(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, semanticTestFile)
	source := "@MAIN\n#DIM VALUE, 2\nCALL TARGET, VALUE:1\n@TARGET(REF ARG)\n#DIM REF ARG, 2\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(result.Project, model.Config{Defines: map[string]bool{}})
	if len(got.Calls) != 1 || len(got.Calls[0].Arguments) != 1 {
		t.Fatalf(testCalls, got.Calls)
	}
	argument := got.Calls[0].Arguments[0]
	if argument.Actual.Kind != model.ActualElement || argument.Actual.Name != "VALUE" ||
		argument.Actual.Suffix != ":1" || !argument.Actual.Exact || !argument.Local {
		t.Fatalf("argument = %#v", argument)
	}
}

func TestAnalyzeOwnsStaticCallArgumentTypes(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIMS TEXT\nCALL TARGET, TEXT\n@TARGET(VALUE)\n#DIM VALUE\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	for _, candidate := range got.Candidates {
		if candidate.Code == "ERA154" {
			return
		}
	}
	t.Fatalf("missing static call type diagnostic: %#v", got.Candidates)
}

func TestExpressionFlowCertaintyPreservesStatementContext(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nSETCOLOR COLOR(\"text\")\nIF COLOR(\"text\")\nENDIF\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	refs := Analyze(loaded.Project, model.Config{}).Expressions
	if len(refs) != 2 || refs[0].FlowCertain || !refs[1].FlowCertain {
		t.Fatalf("expression references = %#v", refs)
	}
}

func TestUntypedNamedParameterDoesNotProduceTypeMismatch(t *testing.T) {
	root := t.TempDir()
	source := "@TEXT(ARGS:0)\n#FUNCTIONS\nRETURNF ARGS:0\n@MAIN(VALUE:0)\n#FUNCTIONS\nVALUE:0 '= TEXT(\"x\")\nRETURNF VALUE:0\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{}).Candidates {
		if candidate.Code == "ERA148" || candidate.Code == "ERA149" || candidate.Code == "ERA154" {
			t.Fatalf("untyped parameter produced type mismatch: %#v", candidate)
		}
	}
}

func TestTryCallListFuncIsNotAnExpressionCall(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nTRYCALLLIST\nFUNC COMMAND(1)\nENDFUNC\n@COMMAND(ARG)\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if len(result.Calls) != 1 || result.Calls[0].Target != "COMMAND" || result.Calls[0].Op != "TRYCALL" ||
		!result.Calls[0].Optional || len(result.Calls[0].Arguments) != 1 {
		t.Fatalf("TRYCALLLIST references = %#v", result.Calls)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA102" {
			t.Fatalf("TRYCALLLIST FUNC produced expression-call diagnostic: %#v", candidate)
		}
	}
}

func TestTryListFuncPublishesTypedReferences(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST USER_NO = 2\nTRYCALLLIST\nFUNC CALL_{USER_NO}(1)\nENDFUNC\nTRYJUMPLIST\nFUNC JUMP_{USER_NO}\nENDFUNC\nTRYGOTOLIST\nFUNC LABEL\nENDFUNC\n$LABEL\n@CALL_2(ARG)\n@JUMP_2\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if len(result.Calls) != 2 || result.Calls[0].Op != "TRYCALL" || result.Calls[0].Target != "CALL_2" ||
		result.Calls[1].Op != "TRYJUMP" || result.Calls[1].Target != "JUMP_2" {
		t.Fatalf(testCalls, result.Calls)
	}
	if len(result.Jumps) != 1 || result.Jumps[0].Target != "LABEL" || !result.Jumps[0].Optional {
		t.Fatalf(testJumps, result.Jumps)
	}
}

func TestAnalyzePublishesExactTypedFormCall(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST USER_NO = 2\nCALLFORM TARGET_{USER_NO}(1)\n@TARGET_2(ARG)\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if len(result.Calls) != 1 || result.Calls[0].Target != "TARGET_2" ||
		len(result.Calls[0].Arguments) != 1 || result.Calls[0].Arguments[0].Source != "1" {
		t.Fatalf(testCalls, result.Calls)
	}
}

func TestAnalyzePreservesAddDefCharaContext(t *testing.T) {
	root := t.TempDir()
	source := "ADDDEFCHARA\n@EVENTFIRST\nADDDEFCHARA\n@SYSTEM_TITLE\nADDDEFCHARA\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	var lines []int
	for _, candidate := range got.Candidates {
		if candidate.Code == "ERA156" && candidate.Message == "ADDDEFCHARA is only valid directly inside SYSTEM_TITLE" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 3 {
		t.Fatalf("ADDDEFCHARA context lines = %v", lines)
	}
	var statuses []model.RuntimeEffectStatus
	for _, effect := range got.RuntimeEffects {
		if effect.Family == model.RuntimeEffectCharacter && effect.Operation == model.RuntimeEffectDefaultCharacter {
			statuses = append(statuses, effect.Status)
		}
	}
	if len(statuses) != 3 || statuses[0] != model.RuntimeEffectRejected ||
		statuses[1] != model.RuntimeEffectRejected || statuses[2] != model.RuntimeEffectCertified {
		t.Fatalf("ADDDEFCHARA effects = %#v", statuses)
	}
}

func TestAnalyzeOwnsFlowCommandContracts(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nREF VALUE, VALUE\nREF VALUE\nCASE IS\nCALL\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Defines: map[string]bool{}})
	want := map[string]bool{
		"REF first argument must be declared REF":      false,
		"REF requires exactly two arguments":           false,
		"CASE IS requires a comparator and expression": false,
		"CALL requires a function name":                false,
	}
	for _, candidate := range got.Candidates {
		if _, ok := want[candidate.Message]; ok {
			want[candidate.Message] = true
		}
	}
	for message, found := range want {
		if !found {
			t.Errorf("missing %q in %#v", message, got.Candidates)
		}
	}
}

func TestAnalyzeOwnsConstAndReadonlyAssignmentDiagnostics(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, semanticTestFile)
	source := "@MAIN\n#DIM CONST VALUE = 1\nVALUE = 2\n++VALUE\nRAND = 3\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(result.Project, model.Config{Defines: map[string]bool{}})
	var codes []string
	for _, candidate := range got.Candidates {
		if candidate.Code == "ERA134" || candidate.Code == "ERA216" {
			codes = append(codes, candidate.Code)
		}
	}
	want := []string{"ERA134", "ERA134", "ERA216"}
	if len(codes) != len(want) {
		t.Fatalf(testCodes, codes, want)
	}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf(testCodes, codes, want)
		}
	}
}

func TestAnalyzeRejectsLiteralNamedReadonlyBuiltinMutation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte("#DIM GLOBAL CHARANUM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := `@MAIN
#DIM CONST FIXED = 1
#DIMS USER_NAME
#DIM USER_I
N = SETVAR("ITEMPRICE", 1)
N = SETVAR("ITEMPRICE:0", 1)
N = VARSETEX("LINECOUNT", 1)
N = SETVAR("RAND", 1)
N = SETVAR("FIXED", 1)
N = SETVAR("CHARANUM", 1)
N = SETVAR("RAND@OTHER", 1)
N = SETVAR("ITEMPRICE:USER_I", 1)
N = SETVAR(USER_NAME, 1)
`
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	got := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var codes []string
	reserved := false
	for _, candidate := range got.Candidates {
		if candidate.Code == "ERA170" && candidate.At.File == filepath.Join(root, semanticGlobalsFile) && candidate.At.Line == 1 {
			reserved = true
		}
		if candidate.Code == "ERA216" || candidate.Code == "ERA178" {
			codes = append(codes, candidate.Code)
		}
	}
	if !reserved {
		t.Fatalf("reserved global declaration was accepted: %#v", got.Candidates)
	}
	want := []string{"ERA216", "ERA216", "ERA216", "ERA216", "ERA178", "ERA216"}
	if len(codes) != len(want) {
		t.Fatalf("codes = %v, want %v; candidates = %#v", codes, want, got.Candidates)
	}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf(testCodes, codes, want)
		}
	}
}
