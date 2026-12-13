package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestArrayCopyRejectsLiteralCharacterVariable(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\n#DIM X, 2\nARRAYCOPY \"CFLAG\", \"X\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if !hasExactCandidate(result.Candidates, "ERA156", "ARRAYCOPY source cannot be a character variable") {
		t.Fatalf("candidates = %#v", result.Candidates)
	}
}

func TestBuiltinReferenceInputTypesRejectKnownWrongValues(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nN = ENUMFILES(1)\nN = ENUMFUNCBEGINSWITH(1)\nN = GETNUM(ABL, 1)\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	lines := []int{}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if len(lines) != 3 || lines[0] != 2 || lines[1] != 3 || lines[2] != 4 {
		t.Fatalf("input type diagnostics = %v; candidates = %#v", lines, result.Candidates)
	}
}

func TestBuiltinReferenceContractsKeepValidNeighbors(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM N\nN = ENUMFUNCBEGINSWITH(\"X\", RESULTS)\nN = ENUMFILES(\".\", \"*.erb\", 1, RESULTS)\nN = GETNUM(ABL, \"x\")\nN = ENUMFUNCBEGINSWITH(\"X\", CSTR:0)\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" && candidate.At.Line >= 3 {
			t.Fatalf("valid reference contract rejected: %#v", result.Candidates)
		}
	}
}

func TestGETMETHLiteralTargetsPreserveWhitespace(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM N\n#DIMS TEXT\nN = GETMETH(\" F \", 0)\nTEXT '= GETMETHS(\"　F　\", \"\")\n@F\n#FUNCTIONS\nRETURNF \"text\"\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("whitespace-bearing dynamic targets were trimmed: %#v", result.Candidates)
		}
	}
}

func TestLiteralFunctionIndexPreservesRuntimeLookupPolicy(t *testing.T) {
	analyzer := projectAnalyzer{
		names:  symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em"}),
		result: model.SemanticResult{Functions: []model.FunctionSymbol{{Name: "F"}}},
	}
	analyzer.symbols = testSymbolIndex(analyzer.names, analyzer.result.Functions, nil)
	if _, ok := analyzer.literalFunctionIndex(" F "); ok {
		t.Fatal("literal function lookup trimmed ASCII whitespace")
	}
	if _, ok := analyzer.literalFunctionIndex("　F　"); ok {
		t.Fatal("literal function lookup trimmed fullwidth whitespace")
	}
	if index, ok := analyzer.literalFunctionIndex("f"); !ok || index != 0 {
		t.Fatalf("literal function lookup did not retain case-folding: %d/%v", index, ok)
	}
}

func TestCountOnlyBuiltinContractsCheckArgumentTypes(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nN = MAP_GETKEYS(1, 2)\nN = DT_ROW_REMOVE(1, \"id\")\nN = GCLEAR(\"bad\", 1)\nN = GDRAWSPRITE(\"bad\", 1)\nN = SPRITECREATE(1, \"bad\")\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	lines := make(map[int]bool)
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			lines[candidate.At.Line] = true
		}
	}
	for line := 2; line <= 6; line++ {
		if !lines[line] {
			t.Fatalf("missing count-contract type diagnostic on line %d: %#v", line, result.Candidates)
		}
	}
}

func TestDeclarationInitializersUseBuiltinResultTypes(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIMS TEXT = ABS(1)\n#DIM N = TOSTR(1)\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	lines := make(map[int]bool)
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" {
			lines[candidate.At.Line] = true
		}
	}
	if !lines[2] || !lines[3] {
		t.Fatalf("initializer return types were not checked: %#v", result.Candidates)
	}
}

func TestCallableBuiltinsRespectSelectedCommandRuntime(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\nCALL FORCE_BEGIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-1824", World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA100" && contains(candidate.Message, "FORCE_BEGIN") {
			return
		}
	}
	t.Fatalf("unavailable callable builtin was accepted: %#v", result.Candidates)
}

func TestNamedVariableContractsResolveScopedLocalsAndBounds(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM VALUE
#DIMS TEXT
#DIM VALUES,2
#DIM CONST LOCKED = 0
SETVAR "VALUE", "bad"
GETVARS "VALUE"
SETVAR "LOCKED", 1
SETVAR "VALUES:2", 1
SETVAR "LOCAL@MAIN", 1
`
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var messages []string
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			messages = append(messages, candidate.Message)
		}
	}
	if len(messages) != 4 {
		t.Fatalf("named variable diagnostics = %#v", result.Candidates)
	}
	for _, message := range messages {
		if message == `argument 2 for built-in method "SETVAR" does not match the named global variable type` {
			continue
		}
		if message == `built-in method "GETVARS" names a global variable of the wrong type` {
			continue
		}
		if message == `built-in method "SETVAR" cannot modify the named constant` {
			continue
		}
		if message == `built-in method "SETVAR" names an array element outside its declaration` {
			continue
		}
		t.Fatalf("unexpected named variable diagnostic %q", message)
	}
}

func TestRefCommandsAreMarkedUnimplementedAfterContractChecks(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM REF SLOT\nREF SLOT, FLAG\nREFBYNAME SLOT, \"FLAG\"\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA213" && candidate.Message == "REF is unimplemented in the reference runtimes" ||
			candidate.Code == "ERA213" && candidate.Message == "REFBYNAME is unimplemented in the reference runtimes" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("candidates = %#v", result.Candidates)
	}
	result = Analyze(loaded.Project, model.Config{Builtins: map[string]bool{"REF": true, "REFBYNAME": true}})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA213" && (candidate.Message == "REF is unimplemented in the reference runtimes" || candidate.Message == "REFBYNAME is unimplemented in the reference runtimes") {
			t.Fatalf("configured override did not suppress stub diagnostic: %#v", result.Candidates)
		}
	}
}

func TestBuiltinOutputReferencesRejectKnownPseudoVariables(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nN = ENUMFUNCBEGINSWITH(\"X\", CHARANUM)\nN = ENUMFILES(\".\", \"*.erb\", 0, CHARANUM)\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" && candidate.Message == "argument 2 for built-in method \"ENUMFUNCBEGINSWITH\" has an incompatible reference type" ||
			candidate.Code == "ERA178" && candidate.Message == "argument 4 for built-in method \"ENUMFILES\" has an incompatible reference type" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("candidates = %#v", result.Candidates)
	}
}

func TestRefFormalAcceptsKnownGlobalAndUnknownOpenWorldNames(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL REF_PROBE(FLAG)\nCALL REF_PROBE(UNKNOWN_NAME)\n@REF_PROBE(OUT)\n#DIM REF OUT\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			t.Fatalf("reference formal rejected valid/open-world source: %#v", result.Candidates)
		}
	}
}

func TestRefFormalRejectsCharacterAndPseudoSystemVariables(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL REF_PROBE(CFLAG:0:0)\nCALL REF_PROBE(CHARANUM)\n@REF_PROBE(OUT)\n#DIM REF OUT\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	lines := []int{}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if len(lines) != 2 || lines[0] != 2 || lines[1] != 3 {
		t.Fatalf("reference diagnostics = %v; candidates = %#v", lines, result.Candidates)
	}
}

func TestUserCharacterStorageKeepsTypeAndCharacterArrayContracts(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte("#DIM CHARADATA USER_C, 2\n#DIMS CHARADATA USER_S, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\nN = SUMCARRAY(USER_C)\nCVARSET USER_C\nVARSET USER_S:0:0, \"\"\nCALL F(USER_C:0:0)\nARRAYCOPY \"USER_C\", \"FLAG\"\n@F(OUT)\n#DIM REF OUT\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	requireCleanSource(t, loaded)
	result := Analyze(loaded.Project, model.Config{})
	if len(result.Candidates) != 2 || !hasInitialValueCandidate(result, "ERA172", 5) || !hasInitialValueCandidate(result, "ERA156", 6) {
		t.Fatalf("character storage diagnostics = %#v", result.Candidates)
	}
	if !result.Globals[1].String || len(result.Globals[1].Dimensions) != 1 {
		t.Fatalf("character string metadata = %#v", result.Globals[1])
	}
}

func TestSortCharaAcceptsUserCharacterData(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte("#DIM CHARADATA USER_C, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\nSORTCHARA USER_C, FORWARD\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" && candidate.At.Line == 2 {
			t.Fatalf("valid CHARADATA rejected: %#v", result.Candidates)
		}
	}
}

func TestSortCharaRejectsOrdinaryVariable(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticGlobalsFile), []byte("#DIM USER_C, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\nSORTCHARA USER_C, FORWARD\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if !hasExactCandidate(result.Candidates, "ERA156", "SORTCHARA argument 1 must be a character variable") {
		t.Fatalf("ordinary variable accepted: %#v", result.Candidates)
	}
}

func hasExactCandidate(candidates []model.DiagnosticCandidate, code, message string) bool {
	for _, candidate := range candidates {
		if candidate.Code == code && candidate.Message == message {
			return true
		}
	}
	return false
}
