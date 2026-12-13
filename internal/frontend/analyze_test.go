package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAnalyzeRecordsSkippedSharpDirectiveEvidence(t *testing.T) {
	source := "[SKIPSTART]\n#UNSUPPORTED\n[SKIPEND]\n@MAIN\n"
	file := model.SourceFile{ID: 1, Path: mainERB, Text: source, Encoding: string(UTF8)}
	project := model.NewProject([]string{file.Path}, []model.SourceFile{file})
	_, candidates, records := preprocessProjectWithSuppressions(project, Request{}, nil)
	if len(candidates) != 1 || candidates[0].Code != "ERA201" {
		t.Fatalf("candidates = %#v", candidates)
	}
	if len(records) != 1 {
		t.Fatalf("records = %#v", records)
	}
	record := records[0]
	if record.Code != "ERA043" || record.File != mainERB || record.Line != 2 || record.Column != 1 ||
		record.Reason != "skip-region" || record.Shape != "#UNSUPPORTED" || record.ContextLine != 1 ||
		record.SourceIdentity != mainERB || record.SourceSHA256 != hex.EncodeToString(func() []byte { d := sha256.Sum256([]byte(source)); return d[:] }()) {
		t.Fatalf("record = %#v", record)
	}
}

func TestAnalyzeRecordsSkippedERHNonSharpEvidence(t *testing.T) {
	source := "[SKIPSTART]\nPRINTL ignored\n[SKIPEND]\n"
	file := model.SourceFile{ID: 1, Path: "macro.erh", Text: source, Encoding: string(UTF8)}
	project := model.NewProject([]string{file.Path}, []model.SourceFile{file})
	_, candidates, records := preprocessProjectWithSuppressions(project, Request{}, nil)
	if len(candidates) != 4 || len(records) != 0 {
		t.Fatalf("candidates = %#v, records = %#v", candidates, records)
	}
	var invalidHeaders int
	for _, candidate := range candidates {
		if candidate.Code == "ERA044" {
			invalidHeaders++
		}
	}
	if invalidHeaders != 3 {
		t.Fatalf("candidates = %#v", candidates)
	}
}

const (
	mainERB           = "main.erb"
	macrosERH         = "macros.erh"
	candidatesFormat  = "candidates = %#v"
	mutationTargetFmt = "mutation target = %q"
	valueIndexOne     = "VALUE:1"
	callsFormat       = "calls = %#v"
)

func preprocessFixture(source string, request Request) (model.SourceFile, []model.DiagnosticCandidate) {
	file := model.SourceFile{ID: 1, Path: mainERB, Text: source, Encoding: string(UTF8)}
	project := model.NewProject([]string{file.Path}, []model.SourceFile{file})
	project, candidates := preprocessProject(project, request, nil)
	return project.SourceView()[0], candidates
}

func TestAnalyzeExpandsMacrosAcrossFilesInSourceOrder(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE FLAG 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nIF FLAG\nPRINTL dead\nENDIF\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{macrosERH, mainERB}, sources)
	project, candidates := preprocessProject(project, Request{}, nil)
	files := project.SourceView()
	if len(candidates) != 0 || len(files[1].Lines) != 4 {
		t.Fatalf("files = %#v, candidates = %#v", files, candidates)
	}
	if got := files[1].StatementAt(files[1].Lines[1].Statement).Operands; got != "0" {
		t.Fatalf("expanded condition = %q", got)
	}
	function, ok := files[1].IR.Statement(files[1].Lines[0].Statement)
	if !ok || function.Text.Owned() || function.Text.File() != files[1].ID {
		t.Fatalf("function text reference = %#v, ok = %v", function.Text, ok)
	}
	condition, ok := files[1].IR.Statement(files[1].Lines[1].Statement)
	if !ok || !condition.Text.Owned() || files[1].IR.Text(condition.Text) != "IF 0" {
		t.Fatalf("expanded text reference = %#v, ok = %v", condition.Text, ok)
	}
}

func TestAnalyzeKeepsHeaderMacrosExactBeforeBodiesWhenRuntimeOrderIsUnknown(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE FLAG 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nIF FLAG\nPRINTL maybe\nENDIF\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{macrosERH, mainERB}, sources)
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[1]
	line := file.Lines[1]
	if line.Ambiguous || file.StatementAt(line.Statement).Operands != "0" {
		t.Fatalf("header macro did not expand exactly: %#v, statement=%#v", line, file.StatementAt(line.Statement))
	}
}

func TestAnalyzeKeepsUnknownHeaderMacrosLiteral(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: "first.erh", Text: "#DEFINE SIZE 1\n", Encoding: string(UTF8)},
		{ID: 2, Path: "second.erh", Text: "#DIM ARRAY, SIZE\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{"first.erh", "second.erh"}, sources)
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[1]
	if file.Lines[0].Ambiguous || file.StatementAt(file.Lines[0].Statement).Text != "#DIM ARRAY, SIZE" {
		t.Fatalf("unknown header macro changed ERH source: %#v", file.Lines[0])
	}
}

func TestAnalyzeKeepsFutureHeaderMacrosLiteral(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: "first.erh", Text: "#DIM ARRAY, SIZE\n", Encoding: string(UTF8)},
		{ID: 2, Path: "second.erh", Text: "#DEFINE SIZE 1\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{"first.erh", "second.erh"}, sources)
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[0]
	if len(file.Lines) == 0 || file.Lines[0].Ambiguous || file.StatementAt(file.Lines[0].Statement).Text != "#DIM ARRAY, SIZE" {
		t.Fatalf("future header macro changed ERH source: %#v", file.Lines)
	}
}

func TestAnalyzeKeepsTransitiveHeaderMacrosLiteral(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: "first.erh", Text: "#DEFINE A B\n#DIM ARRAY, A\n", Encoding: string(UTF8)},
		{ID: 2, Path: "second.erh", Text: "#DEFINE B 1\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{"first.erh", "second.erh"}, sources)
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[0]
	if file.Lines[0].Ambiguous || file.StatementAt(file.Lines[0].Statement).Text != "#DIM ARRAY, A" {
		t.Fatalf("transitive header macro changed ERH source: %#v", file.Lines)
	}
}

func TestAnalyzeKeepsUnrelatedHeaderDefinitionWithConflictingName(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: "header.erh", Text: "#DEFINE SAFE 1\n#DEFINE CONFLICT 2\n", Encoding: string(UTF8)},
		{ID: 2, Path: "other.erh", Text: "#DEFINE CONFLICT 3\n", Encoding: string(UTF8)},
		{ID: 3, Path: "body.erb", Text: "#DIM ARRAY, SAFE\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{"header.erh", "other.erh", "body.erb"}, sources)
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 1 || candidates[0].Code != "ERA143" || !strings.Contains(candidates[0].Message, "header order is unknown") || !strings.Contains(candidates[0].Message, "header.erh:2") || !strings.Contains(candidates[0].Message, "other.erh:1") {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[2]
	if len(file.Lines) == 0 || file.Lines[0].Ambiguous || file.StatementAt(file.Lines[0].Statement).Text != "#DIM ARRAY, 1" {
		t.Fatalf("unrelated header definition was not expanded exactly: %#v", file.Lines)
	}
}

func TestAnalyzeKeepsSameFileMacrosExactWithUnknownOrder(t *testing.T) {
	file := model.SourceFile{ID: 1, Path: macrosERH, Text: "#DEFINE SIZE 1\n#DIM ARRAY, SIZE\n", Encoding: string(UTF8)}
	project := model.NewProject([]string{macrosERH}, []model.SourceFile{file})
	project, candidates := preprocessProject(project, Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	line := project.SourceView()[0].Lines[0]
	if line.Ambiguous {
		t.Fatalf("same-file macro was tainted: %#v", line)
	}
}

func TestAnalyzeReplaysKnownCommonMacroOrder(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	macroPath := filepath.Join(erb, "macros.erh")
	mainPath := filepath.Join(erb, "main.erb")
	if err := os.WriteFile(macroPath, []byte("#DEFINE FLAG 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainPath, []byte("@MAIN\nIF FLAG\nPRINTL maybe\nENDIF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sources := []model.SourceFile{
		{ID: 1, Path: macroPath, Text: "#DEFINE FLAG 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainPath, Text: "@MAIN\nIF FLAG\nPRINTL maybe\nENDIF\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{macroPath, mainPath}, sources)
	project, candidates := preprocessProject(project, Request{
		Root: root, Engine: "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled, SearchSubdirectories: model.TriDisabled, SortWithFilename: model.TriEnabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[1]
	line := file.Lines[1]
	if line.Ambiguous || file.StatementAt(line.Statement).Operands != "0" {
		t.Fatalf("known runtime order did not expand FLAG exactly: %#v, statement=%#v", line, file.StatementAt(line.Statement))
	}
}

func TestAnalyzeKeepsTwoSortedHeadersExactInKnownGameRoot(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(erb, "a.erh")
	secondPath := filepath.Join(erb, "b.erh")
	if err := os.WriteFile(firstPath, []byte("#DEFINE SIZE 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("#DIM ARRAY, SIZE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := model.NewProject([]string{firstPath, secondPath}, []model.SourceFile{
		{ID: 1, Path: firstPath, Text: "#DEFINE SIZE 1\n", Encoding: string(UTF8)},
		{ID: 2, Path: secondPath, Text: "#DIM ARRAY, SIZE\n", Encoding: string(UTF8)},
	})
	project, candidates := preprocessProject(project, Request{
		Root: root, Engine: "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled, SearchSubdirectories: model.TriDisabled, SortWithFilename: model.TriEnabled},
	}, nil)
	if len(candidates) != 0 || project.SourceView()[1].Lines[0].Ambiguous {
		t.Fatalf("known sorted headers = %#v, candidates = %#v", project.SourceView()[1].Lines, candidates)
	}
}

func TestAnalyzeKeepsConflictingHeaderMacrosLiteral(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	macroPath := filepath.Join(erb, "a.erh")
	usePath := filepath.Join(erb, "B.erh")
	if err := os.WriteFile(macroPath, []byte("#DEFINE SIZE 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usePath, []byte("#DIM ARRAY, SIZE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sources := []model.SourceFile{
		{ID: 1, Path: usePath, Text: "#DIM ARRAY, SIZE\n", Encoding: string(UTF8)},
		{ID: 2, Path: macroPath, Text: "#DEFINE SIZE 1\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{usePath, macroPath}, sources)
	project, candidates := preprocessProject(project, Request{
		Root: root, Engine: "common",
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled, SearchSubdirectories: model.TriDisabled, SortWithFilename: model.TriEnabled},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	file := project.SourceView()[0]
	if file.Lines[0].Ambiguous || file.StatementAt(file.Lines[0].Statement).Text != "#DIM ARRAY, SIZE" {
		t.Fatalf("conflicting header macro changed ERH source: %#v", file.Lines[0])
	}
}

func TestAnalyzeRetainsUnknownConditionalForCFG(t *testing.T) {
	file, candidates := preprocessFixture("[IF_PATCH]\n@MAIN\n[ENDIF]\n", Request{})
	if len(candidates) != 0 || len(file.Lines) != 3 {
		t.Fatalf("file = %#v, candidates = %#v", file, candidates)
	}
	if file.Lines[0].CFGCommand != model.CFGPPIf || file.Lines[0].ConditionalDepth != 1 ||
		file.Lines[2].CFGCommand != model.CFGPPFinal || file.Lines[2].ConditionalDepth != 0 {
		t.Fatalf("conditional lines = %#v", file.Lines)
	}
}

func TestInactiveConditionalCannotDefineMacros(t *testing.T) {
	file, candidates := preprocessFixture("[IF_OFF]\n#DEFINE X 0\n#UNKNOWN\n[ENDIF]\n@MAIN\nIF X\nENDIF\n", Request{Defines: map[string]bool{"ON": true}})
	if len(candidates) != 0 {
		t.Fatalf("inactive source diagnostics = %#v", candidates)
	}
	found := false
	for _, line := range file.Lines {
		statement := file.StatementAt(line.Statement)
		if line.Analyze && statement.Command == "IF" {
			found = true
			if statement.Operands != "X" {
				t.Fatalf("inactive macro expanded to %q", statement.Operands)
			}
		}
	}
	if !found {
		t.Fatalf("active IF was lost: %#v", file.Lines)
	}
}

func TestAnalyzeMarksInactiveAndSkippedLines(t *testing.T) {
	file, candidates := preprocessFixture(
		"[IF_PATCH]\n@INACTIVE\n[ENDIF]\n[SKIPSTART]\n@SKIPPED\n[SKIPEND]\n@MAIN\n",
		Request{Defines: map[string]bool{"PATCH": false}},
	)
	if len(file.Lines) != 7 || file.Lines[1].Analyze || file.Lines[4].Analyze || !file.Lines[6].Analyze {
		t.Fatalf("lines = %#v", file.Lines)
	}
	if len(candidates) != 1 || candidates[0].Code != "ERA201" {
		t.Fatalf(candidatesFormat, candidates)
	}
}

func TestAnalyzeSkippedSourceCannotAffectPreprocessing(t *testing.T) {
	file, candidates := preprocessFixture(
		"[SKIPSTART]\n#UNSUPPORTED\n#DEFINE LEAK 1\n[IF_LEAK]\n@SKIPPED\n[ENDIF]\n[SKIPEND]\n@MAIN\nIF LEAK\nENDIF\n",
		Request{},
	)
	if len(candidates) != 1 || candidates[0].Code != "ERA201" {
		t.Fatalf(candidatesFormat, candidates)
	}
	statement, ok := file.IR.Statement(file.Lines[len(file.Lines)-2].Statement)
	if !ok || file.IR.Symbol(statement.Command) != "IF" || file.IR.Text(statement.Text) != "IF LEAK" {
		t.Fatalf("active statement = %#v, ok = %v", statement, ok)
	}
}

func TestAnalyzeMalformedSkipEndDoesNotCloseSkip(t *testing.T) {
	file, candidates := preprocessFixture(
		"[SKIPSTART]\n[SKIPEND ARG]\n@SKIPPED\n[SKIPEND]\n@MAIN\n",
		Request{},
	)
	if len(candidates) != 2 || candidates[0].Code != "ERA040" || candidates[1].Code != "ERA201" {
		t.Fatalf(candidatesFormat, candidates)
	}
	for i := range 4 {
		if file.Lines[i].Analyze {
			t.Fatalf("line %d escaped malformed skip: %#v", i+1, file.Lines[i])
		}
	}
	if !file.Lines[4].Analyze {
		t.Fatalf("valid SKIPEND did not restore analysis: %#v", file.Lines)
	}
}

func TestAnalyzeConditionalInsideSkipConsumesMismatchedMarkers(t *testing.T) {
	file, candidates := preprocessFixture(
		"[SKIPSTART]\n[IF_DEBUG]\n[SKIPEND]\n@SKIPPED\n[ENDIF]\n[SKIPEND]\n@MAIN\n",
		Request{},
	)
	for i := range 7 {
		if file.Lines[i].Analyze {
			t.Fatalf("line %d escaped conditional skip: %#v", i+1, file.Lines[i])
		}
	}
	if len(candidates) == 0 || candidates[0].Code != "ERA201" {
		t.Fatalf(candidatesFormat, candidates)
	}
}

func TestAnalyzeActiveUnknownSharpDirectiveRemainsDiagnostic(t *testing.T) {
	_, candidates := preprocessFixture("@MAIN\n#UNSUPPORTED\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA043" {
		t.Fatalf(candidatesFormat, candidates)
	}
}

func TestAnalyzeCollectsOriginalGotoTargets(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nGOTO LABEL\n$LABEL\nRETURN\n", Request{})
	if len(candidates) != 0 || !file.Targets["MAIN"]["LABEL"] {
		t.Fatalf("targets = %#v, candidates = %#v", file.Targets, candidates)
	}
}

func TestAnalyzeAnnotatesFunctionAndBlockRanges(t *testing.T) {
	file, candidates := preprocessFixture(
		"@FIRST\nIF 1\nPRINTL ok\nENDIF\n@SECOND\nFOR I,0,1\nNEXT\n",
		Request{},
	)
	if len(candidates) != 0 || len(file.Functions) != 2 {
		t.Fatalf("functions = %#v, candidates = %#v", file.Functions, candidates)
	}
	first, second := file.Functions[0], file.Functions[1]
	if file.IR.Symbol(first.Name) != "FIRST" || first.Header != 1 || first.Statements != (model.StatementRange{Start: 1, End: 5}) {
		t.Fatalf("first range = %#v", first)
	}
	if file.IR.Symbol(second.Name) != "SECOND" || second.Header != 5 || second.Statements != (model.StatementRange{Start: 5, End: 8}) {
		t.Fatalf("second range = %#v", second)
	}
	open, _ := file.IR.Statement(file.Lines[1].Statement)
	close, _ := file.IR.Statement(file.Lines[3].Statement)
	if open.Block.Kind != model.BlockIf || open.Block.Role != model.BlockRoleOpen || open.Block.Pair != file.Lines[3].Statement ||
		close.Block.Role != model.BlockRoleClose || close.Block.Pair != file.Lines[1].Statement {
		t.Fatalf("IF annotations = %#v / %#v", open.Block, close.Block)
	}
}

func TestAnalyzeMarksRecoveredBlockWithoutInventingPair(t *testing.T) {
	file, _ := preprocessFixture("@FIRST\nIF 1\n@SECOND\nENDIF\n", Request{})
	open, _ := file.IR.Statement(file.Lines[1].Statement)
	close, _ := file.IR.Statement(file.Lines[3].Statement)
	if !open.Block.Recovered || !open.Block.Fallthrough || open.Block.Pair != 0 {
		t.Fatalf("unclosed opener = %#v", open.Block)
	}
	if !close.Block.Recovered || close.Block.Pair != 0 {
		t.Fatalf("orphan closer = %#v", close.Block)
	}
}

func TestAnalyzeOwnsInvalidFlowLineAnnotations(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\n:INVALID\n@\n$\n", Request{})
	if len(candidates) != 3 || candidates[0].Code != "ERA054" || candidates[1].Code != "ERA055" || candidates[2].Code != "ERA055" {
		t.Fatalf(candidatesFormat, candidates)
	}
	for _, index := range []int{1, 2, 3} {
		record, ok := file.IR.Statement(file.Lines[index].Statement)
		if !ok || record.Flags&model.StatementFlowInvalid == 0 {
			t.Fatalf("line %d record = %#v, ok = %v", index+1, record, ok)
		}
	}
}

func TestAnalyzeOwnsSIFStructureDiagnostics(t *testing.T) {
	_, candidates := preprocessFixture("@MAIN\nSIF 1\n\nPRINTL ok\nSIF 1\nIF 1\nENDIF\nSIF 1\n", Request{})
	var got []string
	for _, candidate := range candidates {
		if candidate.Code == "ERA034" || candidate.Code == "ERA208" {
			got = append(got, candidate.Code)
		}
	}
	if !slices.Equal(got, []string{"ERA208", "ERA034", "ERA034"}) {
		t.Fatalf("SIF candidates = %#v", candidates)
	}
}

func TestAnalyzeSIFDoesNotTreatConditionalDirectiveAsGuardedStatement(t *testing.T) {
	_, candidates := preprocessFixture("@MAIN\nSIF 1\n[IF_UNKNOWN]\nPRINTL ok\n[ENDIF]\n", Request{})
	var got []string
	for _, candidate := range candidates {
		if candidate.Code == "ERA034" || candidate.Code == "ERA208" {
			got = append(got, candidate.Code)
		}
	}
	if len(got) != 0 {
		t.Fatalf("SIF candidates = %#v", candidates)
	}
}

func TestAnalyzeSuppressesFactsWithAmbiguousSyntaxConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Whitespace includes full-width space:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "EMUERA.CONFIG"), []byte("Whitespace includes full-width space:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, mainERB)
	if err := os.WriteFile(path, append([]byte{0xef, 0xbb, 0xbf}, []byte("@MAIN\nPRINTV 1　/　0\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 0 {
		t.Fatalf("ambiguous syntax config produced candidates: %#v", result.Candidates)
	}
	source := result.Project.SourceView()[0]
	if len(source.Lines) < 2 || !source.Lines[1].Ambiguous {
		t.Fatalf("ambiguous syntax line was published as exact: %#v", source.Lines)
	}
	record, _ := source.IR.Statement(source.Lines[1].Statement)
	if record.Detail != 0 {
		t.Fatalf("ambiguous syntax retained typed detail: %#v", record)
	}
}

func TestAnalyzeTreatsAmbiguousContinuationReplacementAsUnknown(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff行連結の改行コードの置換文字列:α\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, mainERB)
	source := append([]byte{0xef, 0xbb, 0xbf}, []byte("@MAIN\n{\nSI\nF 1\n}\n")...)
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA034" || candidate.Code == "ERA208" {
			t.Fatalf("ambiguous continuation was interpreted as SIF: %#v", result.Candidates)
		}
	}
	lines := result.Project.SourceView()[0].Lines
	if len(lines) < 2 || !lines[1].Ambiguous {
		t.Fatalf("ambiguous continuation line was published as exact: %#v", lines)
	}
}

func TestAnalyzeUsesRuntimeDefaultForBareContinuationReplacement(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff行連結の改行コードの置換文字列:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, mainERB)
	source := append([]byte{0xef, 0xbb, 0xbf}, []byte("@MAIN\n{\nSI\nF 1\n}\n")...)
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range result.Project.SourceView()[0].Lines {
		if line.Ambiguous {
			t.Fatalf("explicit empty continuation replacement became ambiguous: %#v", result.Project.SourceView()[0].Lines)
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA034" {
			t.Fatalf("bare continuation replacement overrode the runtime default: %#v", result.Candidates)
		}
	}
}

func TestAnalyzeSkipsMalformedContinuationFacts(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\n{\n#DIM BAD\n} trailing\n}\nRETURN\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	for _, line := range file.Lines {
		if line.Statement == 0 {
			continue
		}
		record, ok := file.IR.Statement(line.Statement)
		if ok && file.IR.Symbol(record.Command) == "#DIM" {
			t.Fatalf("malformed continuation emitted declaration fact: %#v", line)
		}
	}
}

func TestAnalyzeMarksCallsInDeadFormattedBranchExcluded(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nS '= @\"\\@0?{RAND(0)}#safe\\@\"\n", Request{
		ExpressionPolicies: map[string]model.ExpressionPolicy{"S": {Mode: model.ExpressionEvaluationFormatted}},
	})
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	if !ok {
		t.Fatalf("statement detail missing: %#v", record)
	}
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "RAND" || !calls[0].Excluded {
		t.Fatalf("formatted branch calls = %#v", calls)
	}
}

func TestAnalyzeMarksCallsInDeadOptionalBranchesExcluded(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nVALUE = 0 && VARSETEX(\"TARGET\", 1, , 0, 1)\nVALUE = 1 ? 0 # VARSETEX(\"TARGET\", 1, , 0, 1)\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	var excluded int
	for _, line := range file.Lines {
		if line.Statement == 0 {
			continue
		}
		record, ok := file.IR.Statement(line.Statement)
		if !ok {
			continue
		}
		detail, ok := file.IR.StatementDetail(record.Detail)
		if !ok {
			continue
		}
		for _, call := range file.IR.ExpressionCalls(detail.Calls) {
			if file.IR.Symbol(call.Target) == "VARSETEX" && call.Excluded {
				excluded++
			}
		}
	}
	if excluded != 2 {
		t.Fatalf("excluded optional calls = %d, want 2", excluded)
	}
}

func TestAnalyzeExcludesUncertainFormattedBranchesFromRuntimeChecks(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nS '= @\"\\@FLAG?{RAND(0)}#EXISTFILE(\"/missing\")\\@\"\n", Request{
		ExpressionPolicies: map[string]model.ExpressionPolicy{"S": {Mode: model.ExpressionEvaluationFormatted}},
	})
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	if !ok {
		t.Fatalf("statement detail missing: %#v", record)
	}
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "RAND" || !calls[0].Excluded {
		t.Fatalf("uncertain formatted branch calls = %#v, want excluded RAND", calls)
	}
}

func TestAnalyzeUnknownConditionalContinuationDoesNotBreakSIF(t *testing.T) {
	_, candidates := preprocessFixture("@MAIN\n[IF_UNKNOWN]\n{\nSIF 1\n}\n[ENDIF]\nPRINTL ok\n", Request{})
	for _, candidate := range candidates {
		if candidate.Code == "ERA034" {
			t.Fatalf("unknown conditional continuation produced false ERA034: %#v", candidates)
		}
	}
}

func TestAnalyzeAnnotatesTryCatchAndTryList(t *testing.T) {
	file, _ := preprocessFixture(
		"@MAIN\nTRYCCALL TARGET\nCATCH\nENDCATCH\nTRYCALLLIST\nFUNC TARGET\nENDFUNC\n",
		Request{},
	)
	tryCall, _ := file.IR.Statement(file.Lines[1].Statement)
	catch, _ := file.IR.Statement(file.Lines[2].Statement)
	endCatch, _ := file.IR.Statement(file.Lines[3].Statement)
	tryList, _ := file.IR.Statement(file.Lines[4].Statement)
	endFunc, _ := file.IR.Statement(file.Lines[6].Statement)
	if tryCall.Block.Kind != model.BlockCatch || tryCall.Block.Pair != file.Lines[3].Statement ||
		catch.Block.Role != model.BlockRoleBranch || catch.Block.Pair != file.Lines[1].Statement ||
		endCatch.Block.Pair != file.Lines[1].Statement {
		t.Fatalf("catch annotations = %#v / %#v / %#v", tryCall.Block, catch.Block, endCatch.Block)
	}
	if tryList.Block.Kind != model.BlockTryList || tryList.Block.Pair != file.Lines[6].Statement ||
		endFunc.Block.Pair != file.Lines[4].Statement {
		t.Fatalf("try-list annotations = %#v / %#v", tryList.Block, endFunc.Block)
	}
}

func TestAnalyzeStoresCompactAssignmentTarget(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nLOCAL:1 += 2 * 3\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf(candidatesFormat, candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok {
		t.Fatal("assignment statement is missing")
	}
	if got := file.IR.Symbol(record.Target); got != "LOCAL" || record.Flags&model.StatementMutationTargetFlag == 0 {
		t.Fatalf(mutationTargetFmt, got)
	}
	detail, ok := file.IR.StatementDetail(record.Detail)
	assignment, assignmentOK := file.IR.Assignment(detail.Assignment)
	target, targetOK := file.IR.Operand(assignment.Target)
	value, valueOK := file.IR.Operand(assignment.Value)
	if !ok || !assignmentOK || !targetOK || !valueOK || !target.Parsed() || !value.Parsed() ||
		file.IR.Symbol(assignment.Operator) != "+=" {
		t.Fatalf("assignment = %#v, target = %#v, value = %#v", assignment, target, value)
	}
}

func TestAnalyzeStoresTypedIndexUses(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nLOCAL:1 += CFLAG:TARGET:3\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	uses := file.IR.IndexUses(detail.Indexes)
	first, _ := file.IR.Expr(uses[0].Expression)
	second, _ := file.IR.Expr(uses[1].Expression)
	if len(uses) != 2 || file.IR.Symbol(first.Symbol()) != "LOCAL" ||
		file.IR.Symbol(second.Symbol()) != "CFLAG" || !uses[1].Character() {
		t.Fatalf("index uses = %#v", uses)
	}
	for _, use := range uses {
		node, ok := file.IR.Expr(use.Expression)
		if !ok || node.Kind != model.ExprArray || len(file.IR.ExprArgs(node)) == 0 || !use.Complete() {
			t.Fatalf("index expression = %#v, use = %#v", node, use)
		}
	}
}

func TestAnalyzePreservesCharacterSelectorArity(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCFLAG:76 = 1\nCFLAG:TARGET:76 = 1\nCFLAG:ARG:76 = 1\n", Request{})
	for _, want := range []struct {
		line  int
		count int
		first string
	}{
		{1, 1, "76"},
		{2, 2, "TARGET"},
		{3, 2, "ARG"},
	} {
		record, ok := file.IR.Statement(file.Lines[want.line].Statement)
		if !ok {
			t.Fatalf("line %d statement is missing", want.line)
		}
		detail, _ := file.IR.StatementDetail(record.Detail)
		uses := file.IR.IndexUses(detail.Indexes)
		if len(uses) != 1 || !uses[0].Complete() || !uses[0].Character() {
			t.Fatalf("line %d uses = %#v", want.line, uses)
		}
		node, _ := file.IR.Expr(uses[0].Expression)
		args := file.IR.ExprArgs(node)
		if file.IR.Symbol(node.Symbol()) != "CFLAG" || len(args) != want.count {
			t.Fatalf("line %d array = %#v, args = %#v", want.line, node, args)
		}
		first, _ := file.IR.Expr(args[0])
		got := file.IR.Symbol(first.Symbol())
		if first.Kind == model.ExprInteger {
			got = strconv.Itoa(first.Integer())
		}
		if got != want.first {
			t.Fatalf("line %d first selector = %q, want %q", want.line, got, want.first)
		}
	}
}

func TestAnalyzeStoresTypedFormTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCALLFORM TARGET{INDEX}, ARG:1\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	parts := file.IR.FormParts(target.Parts)
	arguments := file.IR.Operands(target.Arguments)
	if !ok || target.Operation != model.FormOperationCall || target.Optional || !target.Complete || target.Ambiguous ||
		len(parts) != 2 || file.IR.Text(parts[0].Text) != "TARGET" || !parts[1].Dynamic() ||
		len(arguments) != 1 || file.IR.Text(arguments[0].Text) != "ARG:1" {
		t.Fatalf("target = %#v, parts = %#v, arguments = %#v", target, parts, arguments)
	}
	if expression, ok := file.IR.Operand(parts[1].Expression); !ok || file.IR.Text(expression.Text) != "INDEX" || !expression.Parsed() {
		t.Fatalf("FORM expression = %#v, ok = %v", expression, ok)
	}
}

func TestAnalyzePreservesUnicodeModuloInsideFormTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCALLFORM TARGET_%TOSTR(N\u3000%\u30002)%\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	parts := file.IR.FormParts(target.Parts)
	if !ok || !target.Complete || target.Ambiguous || len(parts) != 2 || file.IR.Text(parts[0].Text) != "TARGET_" || !parts[1].Dynamic() {
		t.Fatalf("target = %#v, parts = %#v", target, parts)
	}
	expression, ok := file.IR.Operand(parts[1].Expression)
	if !ok || file.IR.Text(expression.Text) != "TOSTR(N\u3000%\u30002)" {
		t.Fatalf("form expression = %#v, ok = %v", expression, ok)
	}
	malformed, _ := preprocessFixture("@MAIN\nCALLFORM TARGET_%TOSTR(N\u3000%\u30002)\n", Request{})
	record, _ = malformed.IR.Statement(malformed.Lines[1].Statement)
	detail, _ = malformed.IR.StatementDetail(record.Detail)
	target, ok = malformed.IR.FormTarget(detail.FormTarget)
	if !ok || !target.Ambiguous {
		t.Fatalf("malformed form target = %#v, ok = %v", target, ok)
	}
}

func TestAnalyzeKeepsBracesInsideFormExpression(t *testing.T) {
	file, _ := preprocessFixture(`@MAIN
CALLFORM TARGET{STRCOUNT("}", "x")}, 1
`, Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	parts := file.IR.FormParts(target.Parts)
	if !ok || !target.Complete || target.Ambiguous || len(parts) != 2 || !parts[1].Dynamic() {
		t.Fatalf("target = %#v, parts = %#v", target, parts)
	}
	expression, ok := file.IR.Operand(parts[1].Expression)
	if !ok || !expression.Parsed() || file.IR.Text(expression.Text) != `STRCOUNT("}", "x")` {
		t.Fatalf("expression = %#v, ok = %v", expression, ok)
	}
}

func TestAnalyzeMarksAmbiguousFormTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nTRYGOTOFORM TARGET%INDEX\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	if !ok || target.Operation != model.FormOperationGoto || !target.Optional || !target.Ambiguous {
		t.Fatalf("target = %#v, ok = %v", target, ok)
	}
}

func TestAnalyzeStoresTryListFuncTargets(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nTRYCALLLIST\nFUNC CALL_{NO}(ARG)\nENDFUNC\nTRYJUMPLIST\nFUNC JUMP_{NO}\nENDFUNC\nTRYGOTOLIST\nFUNC LABEL[SUB]\nENDFUNC\nFUNC OUTSIDE\n", Request{})
	want := []struct {
		line      int
		operation model.FormOperation
		arguments bool
		subname   bool
	}{
		{2, model.FormOperationCall, true, false},
		{5, model.FormOperationJump, false, false},
		{8, model.FormOperationGoto, false, true},
	}
	for _, test := range want {
		record, _ := file.IR.Statement(file.Lines[test.line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		target, ok := file.IR.FormTarget(detail.FormTarget)
		if !ok || target.Operation != test.operation || !target.Optional || !target.Complete || target.Ambiguous ||
			target.HasArguments != test.arguments || target.HasSubname != test.subname {
			t.Fatalf("line %d target = %#v, ok = %v", test.line+1, target, ok)
		}
	}
	record, _ := file.IR.Statement(file.Lines[10].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	if !ok || target.Operation != model.FormOperationNone || !target.Ambiguous {
		t.Fatalf("outside FUNC target = %#v, ok = %v", target, ok)
	}
}

func TestAnalyzeMarksRecoveredTryListTargetsAmbiguous(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nTRYCALLLIST\nFUNC OUTER\nTRYJUMPLIST\nFUNC INNER\nENDFUNC\n", Request{})
	for _, line := range []int{2, 4} {
		record, _ := file.IR.Statement(file.Lines[line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		target, ok := file.IR.FormTarget(detail.FormTarget)
		if !ok || !target.Ambiguous {
			t.Fatalf("line %d target = %#v, ok = %v", line+1, target, ok)
		}
	}
}

func TestAnalyzeParsesTryListTargetAfterMacroExpansion(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE DEST TARGET_\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nTRYCALLLIST\nFUNC DEST{NO}(1)\nENDFUNC\n", Encoding: string(UTF8)},
	}
	project := model.NewProject([]string{macrosERH, mainERB}, sources)
	project, _ = preprocessProject(project, Request{}, nil)
	file := project.SourceView()[1]
	var record model.StatementRecord
	for _, line := range file.Lines {
		candidate, ok := file.IR.Statement(line.Statement)
		if ok && file.IR.Symbol(candidate.Command) == "FUNC" {
			record = candidate
			break
		}
	}
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	parts := file.IR.FormParts(target.Parts)
	if !ok || target.Operation != model.FormOperationCall || target.Ambiguous || !target.HasArguments ||
		len(parts) != 2 || file.IR.Text(parts[0].Text) != "TARGET_" || !parts[1].Dynamic() {
		t.Fatalf("target = %#v, parts = %#v, ok = %v", target, parts, ok)
	}
}

func TestAnalyzeParsesTryListTargetAfterContinuation(t *testing.T) {
	file, candidates := preprocessFixture(
		"@MAIN\nTRYCALLLIST\n{\nFUNC DEST_{NO}(\nARG)\n}\nENDFUNC\n",
		Request{},
	)
	if len(candidates) != 0 {
		t.Fatalf(candidatesFormat, candidates)
	}
	for _, line := range file.Lines {
		record, ok := file.IR.Statement(line.Statement)
		if !ok || file.IR.Symbol(record.Command) != "FUNC" {
			continue
		}
		detail, ok := file.IR.StatementDetail(record.Detail)
		if !ok {
			t.Fatal("missing FUNC detail")
		}
		target, ok := file.IR.FormTarget(detail.FormTarget)
		if !ok || target.Operation != model.FormOperationCall || target.Ambiguous ||
			!target.Complete || !target.HasArguments || target.Arguments.Count != 1 || target.Parts.Count != 2 {
			t.Fatalf("continued FUNC target = %#v, ok = %v", target, ok)
		}
		return
	}
	t.Fatal("continued FUNC statement not found")
}

func TestAnalyzeStoresDoubleEqualCandidateTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nLOCAL:1 == 2\nPRINTL \"TEXT == VALUE\"\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.Operand(detail.DoubleEqual)
	if !ok || !target.Parsed() || file.IR.Text(target.Text) != "LOCAL:1" || !target.Array() {
		t.Fatalf("double-equal target = %#v", target)
	}
	record, _ = file.IR.Statement(file.Lines[2].Statement)
	detail, _ = file.IR.StatementDetail(record.Detail)
	if detail.DoubleEqual != 0 {
		t.Fatalf("quoted double equal target = %d", detail.DoubleEqual)
	}
}

func TestAnalyzeNormalizesStringAssignmentTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nTARGET '= \"VALUE\"\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	assignment, _ := file.IR.Assignment(detail.Assignment)
	target, _ := file.IR.Operand(assignment.Target)
	if !target.Parsed() || file.IR.Text(target.Text) != "TARGET" || file.IR.Symbol(assignment.Operator) != "'=" {
		t.Fatalf("assignment = %#v, target = %#v", assignment, target)
	}
}

func TestAnalyzeStoresCompactIncrementTarget(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nVALUES:INDEX--\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	if got := file.IR.Symbol(record.Target); got != "VALUES" || record.Flags&model.StatementMutationTargetFlag == 0 {
		t.Fatalf(mutationTargetFmt, got)
	}
}

func TestAnalyzeStoresPrefixIncrement(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\n++LOCAL:0\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	if got := file.IR.Symbol(record.Target); got != "LOCAL" || record.Flags&model.StatementMutationTargetFlag == 0 {
		t.Fatalf(mutationTargetFmt, got)
	}
}

func TestAnalyzeStoresTypedConditionOperand(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF VALUE + 1 == 2\nENDIF\n", Request{})
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok {
		t.Fatal("IF statement is missing")
	}
	detail, ok := file.IR.StatementDetail(record.Detail)
	if !ok || detail.Expression == 0 {
		t.Fatal("IF expression is missing")
	}
	operand, ok := file.IR.Operand(detail.Expression)
	if !ok || !operand.Parsed() || file.IR.Text(operand.Text) != "VALUE + 1 == 2" {
		t.Fatalf("operand = %#v", operand)
	}
}

func TestAnalyzeStoresRequestedTypedOperands(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCALL TARGET, VALUE:1\n", Request{
		TypedOperands: map[string]bool{"CALL": true},
	})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	operands := file.IR.Operands(detail.Operands)
	if !ok || len(operands) != 2 || file.IR.Text(operands[0].Text) != "TARGET" ||
		file.IR.Text(operands[1].Text) != valueIndexOne || !operands[1].Parsed() || !operands[1].Array() {
		t.Fatalf("operands = %#v", operands)
	}
}

func TestAnalyzeSharesFlowTypedOperandRange(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCALL TARGET, VALUE:1\n", Request{
		FlowTypedOperands: map[string]bool{"CALL": true},
	})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	operands := file.IR.Operands(detail.Operands)
	if !ok || detail.Operands.Count != 2 || len(operands) != 2 || file.IR.Text(operands[1].Text) != valueIndexOne {
		t.Fatalf("detail = %#v, flow operands = %#v", detail, operands)
	}
}

func TestAnalyzeStoresStaticCallArguments(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nCALL TARGET(VALUE:1, \"x\")\nTRYCALL OTHER, , 2,\n", Request{})
	for line, want := range map[int][]string{1: {valueIndexOne, "\"x\""}, 2: {"", "2"}} {
		record, _ := file.IR.Statement(file.Lines[line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		operands := file.IR.Operands(detail.CallArguments)
		if len(operands) != len(want) {
			t.Fatalf("line %d operands = %#v", line+1, operands)
		}
		for i, value := range want {
			if got := file.IR.Text(operands[i].Text); got != value {
				t.Fatalf("line %d argument %d = %q, want %q", line+1, i+1, got, value)
			}
		}
	}
}

func TestAnalyzeStoresEvaluatedOperands(t *testing.T) {
	policies := map[string]model.ExpressionPolicy{
		"PRINTV":       {Mode: model.ExpressionEvaluationTopLevel},
		"PRINTSINGLEV": {Mode: model.ExpressionEvaluationTopLevel},
		"PRINTL":       {},
	}
	file, _ := preprocessFixture("@MAIN\nPRINTV 1 / 0\nPRINTL 1 / 0\nPRINTSINGLEV 'value=, 1 % 0\nVALUE = 2 / 0\n", Request{ExpressionPolicies: policies})
	want := map[int][]string{
		1: {"1 / 0"}, 2: nil, 3: {"'value=", "1 % 0"}, 4: {"2 / 0"},
	}
	for line, expected := range want {
		record, _ := file.IR.Statement(file.Lines[line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		operands := file.IR.Operands(detail.Evaluated)
		got := make([]string, len(operands))
		for i, operand := range operands {
			got[i] = file.IR.Text(operand.Text)
		}
		if !slices.Equal(got, expected) {
			t.Fatalf("line %d statement operands = %q; evaluated operands = %#v, want %#v", line+1, file.StatementAt(file.Lines[line].Statement).Operands, got, expected)
		}
	}
}

func TestAnalyzeStoresCompactCaseClauses(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nSELECTCASE VALUE\nCASE 1 TO 3, IS >= 5\nENDSELECT\n", Request{})
	record, _ := file.IR.Statement(file.Lines[2].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	clauses := file.IR.CaseClauses(detail.Cases)
	if !ok || len(clauses) != 2 || clauses[0].Comparison || !clauses[1].Comparison ||
		file.IR.Symbol(clauses[1].Operator) != ">=" {
		t.Fatalf("clauses = %#v", clauses)
	}
	first := file.IR.Operands(clauses[0].Values)
	second := file.IR.Operands(clauses[1].Values)
	if len(first) != 2 || len(second) != 1 || file.IR.Text(first[0].Text) != "1" ||
		file.IR.Text(first[1].Text) != "3" || file.IR.Text(second[0].Text) != "5" ||
		first[0].Text.Owned() || second[0].Text.Owned() {
		t.Fatalf("values = %#v / %#v", first, second)
	}
}

func TestCompactCaseRangeIgnoresQuotedTO(t *testing.T) {
	file, _ := preprocessFixture(`@MAIN
SELECTCASE VALUE
CASE "A TO B"
ENDSELECT
`, Request{})
	record, _ := file.IR.Statement(file.Lines[2].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	clauses := file.IR.CaseClauses(detail.Cases)
	if !ok || len(clauses) != 1 {
		t.Fatalf("clauses = %#v", clauses)
	}
	values := file.IR.Operands(clauses[0].Values)
	if len(values) != 1 || file.IR.Text(values[0].Text) != `"A TO B"` {
		t.Fatalf("quoted CASE values = %#v", values)
	}
}

func TestCompactCaseComparisonPreservesUnicodeSourceAfterCaseConversion(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nSELECTCASE VALUE\nCASE ıS >= ſ\nENDSELECT\n", Request{})
	record, _ := file.IR.Statement(file.Lines[2].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	clauses := file.IR.CaseClauses(detail.Cases)
	if !ok || len(clauses) != 1 || !clauses[0].Comparison || file.IR.Symbol(clauses[0].Operator) != ">=" {
		t.Fatalf("clauses = %#v", clauses)
	}
	values := file.IR.Operands(clauses[0].Values)
	if len(values) != 1 || file.IR.Text(values[0].Text) != "ſ" {
		t.Fatalf("values = %#v", values)
	}
}

func TestAnalyzeStoresExpressionCallNames(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF FIRST(1) && SECOND(2)\nENDIF\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	calls := file.IR.ExpressionCalls(detail.Calls)
	if !ok || record.Flags&model.StatementCallsParsed == 0 || len(calls) != 2 ||
		file.IR.Symbol(calls[0].Target) != "FIRST" || file.IR.Symbol(calls[1].Target) != "SECOND" ||
		file.IR.Text(file.IR.Operands(calls[0].Arguments)[0].Text) != "1" ||
		file.IR.Text(file.IR.Operands(calls[1].Arguments)[0].Text) != "2" {
		t.Fatalf("record = %#v, calls = %#v", record, calls)
	}
	empty, _ := file.IR.Statement(file.Lines[2].Statement)
	if empty.Flags&model.StatementCallsParsed == 0 {
		t.Fatalf("empty calls were not classified: %#v", empty)
	}
}

func TestAnalyzeDropsTrailingExpressionCallOmission(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF GROUPMATCH(VALUE, 1,)\nENDIF\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || len(file.IR.Operands(calls[0].Arguments)) != 2 {
		t.Fatalf(callsFormat, calls)
	}
}

func TestAnalyzeRetainsLeadingExpressionCallOmission(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF GET_STR(, \"name\", 1)\nENDIF\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 {
		t.Fatalf(callsFormat, calls)
	}
	operands := file.IR.Operands(calls[0].Arguments)
	if len(operands) != 3 || file.IR.Text(operands[0].Text) != "" || file.IR.Text(operands[1].Text) != "\"name\"" {
		t.Fatalf("operands = %#v", operands)
	}
}

func TestAnalyzeDoesNotTreatStringAssignmentMarkerAsCall(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nLOCALS '= (VALUE)\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	if calls := file.IR.ExpressionCalls(detail.Calls); len(calls) != 0 {
		t.Fatalf(callsFormat, calls)
	}
}

func TestAssignmentEqualIgnoresQuotedEqualsInCallArguments(t *testing.T) {
	line := `CALL SINK(STOP("a=b"))`
	if equal := assignmentEqual(line); equal != -1 {
		t.Fatalf("assignment marker at %d in %q", equal, line)
	}
	file, _ := preprocessFixture("@MAIN\n"+line+"\n", Request{})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "STOP" {
		t.Fatalf("calls = %#v", calls)
	}
}

func TestAnalyzeStoresCallsFromEvaluatedRawOperands(t *testing.T) {
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{
		"PRINTFORM": {Mode: model.ExpressionEvaluationFormatted},
		"PRINTV":    {Mode: model.ExpressionEvaluationTopLevel},
		"GCLEAR":    {Mode: model.ExpressionEvaluationEagerPrefix, Eager: 1},
	}}
	file, _ := preprocessFixture("@MAIN\nPRINTFORM {FORMCALL(1)} %PERCENTCALL(2)%\nPRINTV FIRST(3), SECOND(4)\nGCLEAR 0, COLOR(5)\n", request)
	wants := [][]string{{"FORMCALL", "PERCENTCALL"}, {"FIRST", "SECOND"}, {"COLOR"}}
	for i, want := range wants {
		record, _ := file.IR.Statement(file.Lines[i+1].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		calls := file.IR.ExpressionCalls(detail.Calls)
		if len(calls) != len(want) {
			t.Fatalf("line %d calls = %#v", i+2, calls)
		}
		for j, name := range want {
			if file.IR.Symbol(calls[j].Target) != name {
				t.Fatalf("line %d call %d = %q", i+2, j, file.IR.Symbol(calls[j].Target))
			}
		}
	}
}

func TestAnalyzeSkipsCallsFromNonEvaluatedCommandOperands(t *testing.T) {
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{
		"DRAWLINE":  {Mode: model.ExpressionEvaluationNone},
		"CALLEVENT": {Mode: model.ExpressionEvaluationNone},
	}}
	file, _ := preprocessFixture("@MAIN\nDRAWLINE MISSING()\nCALLEVENT MISSING()\n", request)
	for line := 1; line <= 2; line++ {
		record, _ := file.IR.Statement(file.Lines[line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		if calls := file.IR.ExpressionCalls(detail.Calls); len(calls) != 0 {
			t.Fatalf("line %d calls = %#v", line+1, calls)
		}
	}
}

func TestStaticCallArgumentsFollowModelCommandClassification(t *testing.T) {
	commands := []string{"CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP"}
	for _, command := range commands {
		file, _ := preprocessFixture("@MAIN\n"+command+" TARGET, VALUE\n", Request{})
		record, _ := file.IR.Statement(file.Lines[1].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		if !model.IsStaticCall(command) || len(file.IR.Operands(detail.CallArguments)) != 1 {
			t.Fatalf("%s call arguments = %#v", command, detail.CallArguments)
		}
	}
}

func TestAnalyzeRespectsDebugAndEagerEvaluation(t *testing.T) {
	policy := map[string]model.ExpressionPolicy{
		"DEBUGPRINTFORM": {Mode: model.ExpressionEvaluationFormatted, DebugOnly: true},
		"GCLEAR":         {Mode: model.ExpressionEvaluationEagerPrefix, Eager: 1},
	}
	file, _ := preprocessFixture("@MAIN\nDEBUGPRINTFORM {IGNORED(1)}\nGCLEAR -1, IGNORED(2)\n", Request{ExpressionPolicies: policy})
	for i := 1; i <= 2; i++ {
		record, _ := file.IR.Statement(file.Lines[i].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		want := i - 1
		if calls := file.IR.ExpressionCalls(detail.Calls); len(calls) != want {
			t.Fatalf("line %d calls = %#v", i+1, calls)
		}
	}
	debug, _ := preprocessFixture("@MAIN\nDEBUGPRINTFORM {KEPT(1)}\n", Request{ExpressionPolicies: policy, Debug: true})
	record, _ := debug.IR.Statement(debug.Lines[1].Statement)
	detail, _ := debug.IR.StatementDetail(record.Detail)
	if calls := debug.IR.ExpressionCalls(detail.Calls); len(calls) != 1 || debug.IR.Symbol(calls[0].Target) != "KEPT" {
		t.Fatalf("debug calls = %#v", calls)
	}
}

func TestAnalyzeMarksStrictFullWidthSyntaxInvalid(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nCASE 1　TO　3\n", Request{
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled,
			CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled},
	})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
		t.Fatalf("invalid statement record = %#v", record)
	}
}

func TestAnalyzeSuppressesTypedDetailsForInvalidFunctionHeader(t *testing.T) {
	file, candidates := preprocessFixture("@F(ARG　=1)\nRETURNF 0\n", Request{
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled,
			CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled},
	})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[0].Statement)
	if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
		t.Fatalf("invalid function header record = %#v", record)
	}
}

func TestAnalyzeSuppressesTypedDetailsForInvalidFormattedExpression(t *testing.T) {
	file, candidates := preprocessFixture(`@MAIN
S '= @"\@0　+ 0?ok#%1 / 0%\@"
`, Request{
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriEnabled,
			CompatiFunctionNoignoreCase: model.TriDisabled, SystemAllowFullSpace: model.TriDisabled},
		ExpressionPolicies: map[string]model.ExpressionPolicy{
			"S": {Mode: model.ExpressionEvaluationFormatted},
		},
	})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
		t.Fatalf("invalid formatted expression record = %#v", record)
	}
}

func TestAnalyzeRejectsMalformedStaticCallSuffix(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nCALL STOP(1)EXTRA\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
		t.Fatalf("malformed call record = %#v", record)
	}
}

func TestAnalyzeRejectsMalformedFormCallSuffix(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nCALLFORM STOP(1)EXTRA\n", Request{})
	if len(candidates) != 1 || candidates[0].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok || record.Flags&model.StatementSyntaxInvalid == 0 || record.Detail != 0 {
		t.Fatalf("malformed Form-call record = %#v", record)
	}
}

func TestAnalyzeDoesNotResolveMacrosWithUnknownIgnoreCase(t *testing.T) {
	source := model.SourceFile{ID: 1, Path: mainERB, Text: "[IF_FOO]\nPRINTL branch\n[ENDIF]\n", Encoding: string(UTF8)}
	builder := model.NewIRBuilder([]string{source.Text})
	lines, _, _, candidates, _, _ := preprocessSource(source, source.Text, map[string]string{"FOO": "0"}, nil, builder, Request{
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown},
	}, nil, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	if len(lines) < 2 || lines[1].ConditionalDepth == 0 {
		t.Fatalf("macro branch was treated as exact: %#v", lines)
	}
}

func TestAnalyzeTaintsCyclicMacroExpansion(t *testing.T) {
	source := model.SourceFile{ID: 1, Path: mainERB, Text: "@MAIN\nIF 0 && A\nPRINTL maybe\nENDIF\n", Encoding: string(UTF8)}
	builder := model.NewIRBuilder([]string{source.Text})
	lines, _, _, candidates, _, _ := preprocessSource(source, source.Text, map[string]string{"A": "B", "B": "A"}, nil, builder, Request{}, nil, nil)
	if len(candidates) != 1 || candidates[0].Code != "ERA144" {
		t.Fatalf("candidates = %#v", candidates)
	}
	if len(lines) < 2 || !lines[1].Ambiguous {
		t.Fatalf("cyclic macro line was exact: %#v", lines)
	}
	record, ok := builder.Reader().Statement(lines[1].Statement)
	if !ok || record.Flags&(model.StatementSyntaxInvalid|model.StatementUncertainOperands) == 0 {
		t.Fatalf("cyclic macro record = %#v", record)
	}
}

func TestAnalyzeRecoversMalformedConditionalOpener(t *testing.T) {
	_, candidates := preprocessFixture("[IF FEATURE\nPRINTL disabled\n[ENDIF]\n", Request{Defines: map[string]bool{}})
	if len(candidates) != 1 || candidates[0].Code != "ERA041" {
		t.Fatalf("candidates = %#v", candidates)
	}
}

func TestPrefixIncrementIsExecutableStatement(t *testing.T) {
	for _, text := range []string{"++USER_VALUE", "--USER_VALUE", "++USER_ARRAY:0", " -- USER_VALUE", "++GETNUM"} {
		file, _ := preprocessFixture("@MAIN\n"+text+"\n", Request{})
		line := file.Lines[1]
		record, ok := file.IR.Statement(line.Statement)
		if !ok || !line.Analyze || record.Kind != model.StatementCommand {
			t.Fatalf("%q is not executable: %+v, %+v", text, line, record)
		}
		detail, ok := file.IR.StatementDetail(record.Detail)
		if !ok || detail.Increment == 0 || detail.IncrementBy == 0 {
			t.Fatalf("%q lacks increment target: %+v", text, detail)
		}
		if file.IR.Symbol(record.Command) != "" || detail.Calls.Count != 0 {
			t.Fatalf("%q was classified as a command or call: %+v, %+v", text, record, detail)
		}
	}
}

func TestInvalidPrefixIncrementIsDiagnosed(t *testing.T) {
	for _, text := range []string{"++", "--1", "++(1+2)", "++USER_A+1"} {
		_, diagnostics := preprocessFixture("@MAIN\n"+text+"\n", Request{})
		found := false
		for _, diagnostic := range diagnostics {
			found = found || diagnostic.Code == "ERA159" && diagnostic.At.Line == 2
		}
		if !found {
			t.Fatalf("%q was accepted: %+v", text, diagnostics)
		}
	}
}
