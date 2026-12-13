package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestLoadReturnsOrderedDecodedSources(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "b.erb"), []byte("@B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.erh"), []byte("#DIM X\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	sources := result.Project.Sources()
	if len(sources) != 2 || filepath.Base(sources[0].Path) != "a.erh" || sources[0].ID != 1 {
		t.Fatalf("unexpected sources: %#v", sources)
	}
	if len(result.Candidates) != 0 {
		t.Fatalf("unexpected candidates: %#v", result.Candidates)
	}
}

func TestLoadReportsDecodeCandidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.erb")
	if err := os.WriteFile(path, []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: path})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.SourcesComplete() || len(result.Project.Sources()) != 0 || len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA001" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestLoadReportsDiscoveryReadErrorAndKeepsSources(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	broken := filepath.Join(root, "broken.erb")
	if err := os.Symlink("missing.erb", broken); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.SourcesComplete() || !result.Project.SourceSetAmbiguous() {
		t.Fatalf("project completeness: complete=%t ambiguous=%t", result.Project.SourcesComplete(), result.Project.SourceSetAmbiguous())
	}
	if len(result.Project.Sources()) != 1 || result.Project.Sources()[0].Path != filepath.Join(root, "main.erb") {
		t.Fatalf("sources=%#v", result.Project.Sources())
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA000" || result.Candidates[0].At.File != broken {
		t.Fatalf("discovery candidates=%#v", result.Candidates)
	}
}

func TestLoadMarksSymlinkCyclePartialWithoutReadDiagnostic(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestSource(t, filepath.Join(target, "main.erb"))
	if err := os.Symlink("..", filepath.Join(target, "cycle")); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.SourcesComplete() || !result.Project.SourceSetAmbiguous() {
		t.Fatalf("project completeness: complete=%t ambiguous=%t", result.Project.SourcesComplete(), result.Project.SourceSetAmbiguous())
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" {
			t.Fatalf("cycle produced read diagnostic: %#v", result.Candidates)
		}
	}
}

func TestLoadReportsUnreadableIgnoreFileOnce(t *testing.T) {
	root := t.TempDir()
	writeTestSource(t, filepath.Join(root, "main.erb"))
	ignore := filepath.Join(root, ".eracheckignore")
	if err := os.Symlink("missing-ignore", ignore); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("ERA000 count=%d candidates=%#v", count, result.Candidates)
	}
}

func TestLoadMarksCommonHashDirectorySourcesIncomplete(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ERB", "#patch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@PATCH(ARG)\nRETURN\n@MAIN\nCALL PATCH, 1\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "#patch", "patch.erb"), []byte("@PATCH\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	sources := result.Project.Sources()
	optional := false
	for _, source := range sources {
		optional = optional || source.SourceSetAmbiguous
	}
	if len(sources) != 2 || !optional || !result.Project.SourcesComplete() || !result.Project.SourceSetAmbiguous() {
		t.Fatalf("common hash-directory sources = %d, complete=%t, set-ambiguous=%t", len(result.Project.Sources()), result.Project.SourcesComplete(), result.Project.SourceSetAmbiguous())
	}
}

func TestCommonHashOnlySourceFactsRemainAmbiguous(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ERB", "#patch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@PATCH(ARG)\nRETURN\n@MAIN\nCALL PATCH, 1\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "#patch", "patch.erb"), []byte("@PATCH(ARG, OTHER\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	optionalPath := filepath.Join(root, "ERB", "#patch", "patch.erb")
	for _, candidate := range result.Candidates {
		if candidate.At.File == optionalPath {
			t.Fatalf("optional hash source produced a frontend diagnostic: %#v", candidate)
		}
	}
	semantics := semantic.Analyze(result.Project, model.Config{Engine: "common", World: "closed"})
	for _, candidate := range semantics.Candidates {
		if candidate.At.File == optionalPath {
			t.Fatalf("optional hash source produced a semantic diagnostic: %#v", candidate)
		}
	}
	found := map[string]int{}
	for _, function := range semantics.Functions {
		if function.Name == "PATCH" && (function.At.File != filepath.Join(root, "ERB", "main.erb") || function.Ambiguous) {
			t.Fatalf("optional hash function tainted root definition: %#v", function)
		}
		if function.Name == "MAIN" && (function.At.File != filepath.Join(root, "ERB", "main.erb") || function.Ambiguous) {
			t.Fatalf("root function was tainted or replaced by optional hash source: %#v", function)
		}
		if function.Name == "PATCH" || function.Name == "MAIN" {
			found[function.Name]++
		}
	}
	if found["PATCH"] != 1 || found["MAIN"] != 1 {
		t.Fatalf("root functions were not retained exactly once: %#v", semantics.Functions)
	}
}

func TestUnknownRenameSettingKeepsRenamedStructureUncertain(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "_Rename.csv"), []byte("IF 1,COND\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use _Rename.csv file:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "EMUERA.CONFIG"), []byte("Use _Rename.csv file:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(filepath.Join(root, "emuera.config"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(filepath.Join(root, "EMUERA.CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, second) {
		t.Skip("case-insensitive filesystem cannot create both configuration paths")
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\n[[COND]]\nPRINTL text\nENDIF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	files := result.Project.Sources()
	if len(files) != 1 || len(files[0].Lines) < 2 {
		t.Fatalf("renamed source missing: %#v", files)
	}
	line := files[0].Lines[1]
	if !line.Analyze || !line.Ambiguous || files[0].StatementAt(line.Statement).Text != "[[COND]]" {
		t.Fatalf("rename-dependent line was not retained uncertain: %#v, statement=%#v", line, files[0].StatementAt(line.Statement))
	}
	for _, candidate := range CheckStructure(result.Project) {
		if candidate.Code == "ERA022" {
			t.Fatalf("unknown rename setting produced definite structure diagnostic: %#v", candidate)
		}
	}
}

func TestAmbiguousRenamePathSuppressesDependentCascade(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"_Rename.csv", "_RENAME.CSV"} {
		if err := os.WriteFile(filepath.Join(root, "CSV", name), []byte("F2,F\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use _Rename.csv file:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@[[F]]\nRETURN\n@MAIN\nCALL F2, 1\nCALL MISSING, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(result.Project, model.Config{Engine: "emuera-em", World: "closed"})
	candidates := append(append([]model.DiagnosticCandidate{}, result.Candidates...), semantics.Candidates...)
	candidates = append(candidates, CheckStructure(result.Project)...)
	foundNormal := false
	for _, candidate := range candidates {
		if candidate.Code == "ERA100" && candidate.At.Line == 5 {
			foundNormal = true
		}
		if candidate.At.Line <= 4 && (candidate.Code == "ERA055" || candidate.Code == "ERA037" || candidate.Code == "ERA100") {
			t.Fatalf("ambiguous rename cascade = %#v", candidate)
		}
	}
	if !foundNormal {
		t.Fatalf("unrenamed undefined call lost its diagnostic: %#v", candidates)
	}
}

func TestAmbiguousRenameTaintsNestedStructureUntilFunctionBoundary(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"_Rename.csv", "_RENAME.CSV"} {
		if err := os.WriteFile(filepath.Join(root, "CSV", name), []byte("IF 1,COND\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use _Rename.csv file:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\n[[COND]]\nIF 1\nPRINTL body\nENDIF\nENDIF\n@OTHER\nCALL MISSING, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(result.Project, model.Config{Engine: "emuera-em", World: "closed"})
	candidates := append(append([]model.DiagnosticCandidate{}, result.Candidates...), semantics.Candidates...)
	candidates = append(candidates, CheckStructure(result.Project)...)
	for _, candidate := range candidates {
		if candidate.At.Line <= 7 && (candidate.Code == "ERA022" || candidate.Code == "ERA037" || candidate.Code == "ERA055") {
			t.Fatalf("ambiguous nested structure escaped suppression: %#v", candidate)
		}
	}
	foundNormal := false
	for _, candidate := range candidates {
		foundNormal = foundNormal || candidate.Code == "ERA100" && candidate.At.Line == 8
	}
	if !foundNormal {
		t.Fatalf("unrelated function lost its undefined call diagnostic: %#v", candidates)
	}
}

func TestAmbiguousRenameOperandDoesNotTaintFollowingCall(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"_Rename.csv", "_RENAME.CSV"} {
		if err := os.WriteFile(filepath.Join(root, "CSV", name), []byte("F2,F\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use _Rename.csv file:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nPRINTL [[TEXT]]\nCALL MISSING, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(result.Project, model.Config{Engine: "emuera-em", World: "closed"})
	candidates := append(append([]model.DiagnosticCandidate{}, result.Candidates...), semantics.Candidates...)
	candidates = append(candidates, CheckStructure(result.Project)...)
	for _, candidate := range candidates {
		if candidate.Code == "ERA100" && candidate.At.Line == 3 {
			return
		}
	}
	t.Fatalf("following undefined call lost its diagnostic: %#v", candidates)
}

func TestLoadDoesNotCertifyConflictingCasePolicy(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("#DEFINE foo 1\n#DEFINE FOO 2\n@MAIN\nPRINTL foo\nif 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Ignore case:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "EMUERA.CONFIG"), []byte("Ignore case:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA143" || candidate.Code == "ERA023" {
			t.Fatalf("conflicting case policy produced a definite diagnostic: %#v", candidate)
		}
	}
	for _, candidate := range CheckStructure(result.Project) {
		if candidate.Code == "ERA023" {
			t.Fatalf("conflicting case policy produced a structural diagnostic: %#v", candidate)
		}
	}
	var ambiguous bool
	for _, source := range result.Project.Sources() {
		for _, line := range source.Lines {
			ambiguous = ambiguous || line.Ambiguous
		}
	}
	if !ambiguous {
		t.Fatalf("conflicting case policy was treated as exact: %#v", result.Project.Sources())
	}
}

func TestLoadKeepsFunctionHeaderExactWithConflictingFunctionCasePolicy(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@Foo\nRETURN\n@MAIN\nif 1\nENDIF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Do not ignore case for functions and attributes:YES\nDo not ignore case for functions and attributes:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	sources := result.Project.Sources()
	if len(sources) != 1 || len(sources[0].Lines) == 0 || sources[0].Lines[0].Ambiguous || sources[0].StatementAt(sources[0].Lines[0].Statement).Kind != model.StatementFunction || sources[0].StatementAt(sources[0].Lines[0].Statement).Text != "@Foo" {
		t.Fatalf("function policy ambiguity tainted or dropped the stable header: %#v", sources)
	}
	for _, candidate := range CheckStructure(result.Project) {
		if candidate.Code == "ERA023" {
			t.Fatalf("conflicting function case policy produced a structural diagnostic: %#v", candidate)
		}
	}
}

func TestConflictingCasePolicyKeepsDefiniteUnclosedDirectives(t *testing.T) {
	for _, test := range []struct{ source, code string }{
		{"[IF_feature]\nPRINTL text\n", "ERA036"},
		{"[SKIPSTART]\nprintl text\n", "ERA029"},
	} {
		root := t.TempDir()
		for name, text := range map[string]string{
			"main.erb": test.source, "emuera.config": "Ignore case:YES\nIgnore case:NO\n",
		} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		result, err := Load(Request{Root: root, Engine: "emuera-em"})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == test.code
		}
		if !found {
			t.Errorf("lost %s for %q: %+v", test.code, test.source, result.Candidates)
		}
	}
}

func TestLoadKeepsFileIDsContiguousAfterDecodeFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.erb"), []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.erb"), []byte("@MAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.FileCount() != 2 || len(result.Project.Sources()) != 1 || result.Project.Sources()[0].ID != 1 {
		t.Fatalf("files=%d sources=%#v", result.Project.FileCount(), result.Project.Sources())
	}
}

func TestLoadLocalizesCommonRuntimeOutputDecodeDifferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nPRINTL α\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: path, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	sources := result.Project.Sources()
	if len(sources) != 1 || sources[0].DecodingAmbiguous || !sources[0].DecodingUncertainLines[2] {
		t.Fatalf("source ambiguity = %#v", sources)
	}
	if len(sources[0].Lines) != 2 || sources[0].Lines[0].Ambiguous || !sources[0].Lines[1].Ambiguous {
		t.Fatalf("source lines were not marked ambiguous: %#v", sources[0].Lines)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA001" {
			t.Fatalf("valid divergent decoding produced ERA001: %#v", candidate)
		}
	}
}

func TestLoadKeepsDecodingUncertainWhenNamesDiffer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nCALL USER_い@NAME\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: path, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	sources := result.Project.Sources()
	if len(sources) != 1 || !sources[0].DecodingAmbiguous || !sources[0].Lines[0].Ambiguous {
		t.Fatalf("source ambiguity = %#v", sources)
	}
}

func TestLoadKeepsDecodingUncertainWhenMacrosCanChangeOutput(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "vars.erh"), []byte("#DEFINE ALIAS 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nPRINTL α\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Load(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range result.Project.Sources() {
		if filepath.Ext(source.Path) == ".erb" {
			if !source.DecodingAmbiguous {
				t.Fatalf("source ambiguity = %#v", source)
			}
			return
		}
	}
	t.Fatal("missing ERB source")
}

func TestAmbiguousDecodedMacroDoesNotSeedLaterFacts(t *testing.T) {
	header := model.SourceFile{ID: 1, Path: "macros.erh", Text: "#DEFINE SIZE 1\n", Encoding: string(UTF8), DecodingAmbiguous: true}
	body := model.SourceFile{ID: 2, Path: "main.erb", Text: "#DIM ARRAY, SIZE\n", Encoding: string(UTF8)}
	project := model.NewProject([]string{header.Path, body.Path}, []model.SourceFile{header, body})
	project, candidates := preprocessProject(project, Request{Engine: "common"}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	lines := project.SourceView()[1].Lines
	if len(lines) == 0 || !lines[0].Ambiguous {
		t.Fatalf("ambiguous macro was used as an exact fact: %#v", lines)
	}
}
