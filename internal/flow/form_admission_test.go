package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowsummary "github.com/prepaser/eracheck/internal/flow/internal/summary"

	"os"
	"path/filepath"
	"slices"
	"testing"
)

func formProjectFixture(t testing.TB, files map[string]string) (*projectIR, string) {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return project, root
}

func TestSummaryFormFilesFollowSourceOrder(t *testing.T) {
	project, root := formProjectFixture(t, map[string]string{
		"plain.ERB":  "@PLAIN\nPRINTL text\nRETURN\n@DEST\nRETURN\n",
		"z-form.ERB": "@ZETA\nCALLFORM DEST\nRETURN\n",
		"a-form.ERB": "@ALPHA\nCALLFORM DEST\nRETURN\n",
	})
	if project.result.Errors != 0 {
		t.Fatalf("invalid FORM fixture: %#v", project.result.Diagnostics)
	}
	want := []string{filepath.Join(root, "a-form.ERB"), filepath.Join(root, "z-form.ERB")}
	first := project.SummaryFormFiles()
	second := project.SummaryFormFiles()
	if !slices.Equal(first, want) || !slices.Equal(second, want) {
		t.Fatalf("FORM source order = %v / %v, want %v", first, second, want)
	}
}

func TestSummaryFormFunctionFilterSelectsFormOwners(t *testing.T) {
	project, root := formProjectFixture(t, map[string]string{
		"functions.ERB": "@PLAIN\nPRINTL plain\n@FORM\nCALLFORM TARGET\n@OTHER\nPRINTL other\n"})
	path := filepath.Join(root, "functions.ERB")
	filter, ok := project.SummaryFormFunctionFilter(path, project.sources[path])
	if !ok || len(filter) != 1 || !filter["FORM"] {
		t.Fatalf("function FORM filter = %#v, %v", filter, ok)
	}
}

func TestSummaryFormFunctionFilterFallsBackForTopLevelForm(t *testing.T) {
	project, root := formProjectFixture(t, map[string]string{
		"top-level.ERB": "CALLFORM TARGET\n@MAIN\nPRINTL main\n",
	})
	path := filepath.Join(root, "top-level.ERB")
	filter, ok := project.SummaryFormFunctionFilter(path, project.sources[path])
	if ok || filter != nil {
		t.Fatalf("top-level FORM unexpectedly filtered: %#v, %v", filter, ok)
	}
}

func TestCFGFunctionFilterMatchesWholeFileDiscovery(t *testing.T) {
	for _, body := range []string{
		"TARGET '= \"STOP\"\nCALLFORM %TARGET%",
		"#DIM IDX\nIDX=1\nIF IDX==1\nTARGET '= \"STOP\"\nELSE\nTARGET '= \"OTHER\"\nENDIF\nCALLFORM %TARGET%,3",
		"TARGET '= \"STOP\"\nTRYCALLFORM %TARGET%",
	} {
		testFunctionFilterDiscovery(t, body)
	}
}

func testFunctionFilterDiscovery(t *testing.T, body string) {
	t.Helper()
	project, _ := formProjectFixture(t, map[string]string{
		"main.erb": "@STOP(ARG)\n#FUNCTION\nRETURN\n@PLAIN\nPRINTL plain\n@FORM\n#DIMS TARGET\n" + body + "\n",
	})
	globalConstants := flowproof.GlobalConstValues(project.globalDecls)
	summaries := flowcall.FunctionSummaryFacts(project.functionSummaries)
	symbolFacts := project.ProjectSymbolFacts()
	available := project.AvailableFunctions()
	invocations := flowsummary.ResolvedSummaryInvocations(project.calls, project.exprRefs, project.functionSummaries)
	authorities := flowcall.FunctionSummaryAuthorities(project.functionSummaries, project.namePolicy)
	filters := project.formDiscoveryFilters
	if len(filters) == 0 {
		t.Fatal("fixture did not exercise the function filter")
	}
	project.formDiscoveryFilters = nil
	whole := project.DiscoverFormCalls(globalConstants, summaries, symbolFacts, available, false, invocations, authorities)
	project.formDiscoveryFilters = filters
	filtered := project.DiscoverFormCalls(globalConstants, summaries, symbolFacts, available, false, invocations, authorities)
	if len(whole) != len(filtered) || len(whole) != 1 || callIdentity(whole[0]) != callIdentity(filtered[0]) {
		t.Fatalf("filtered discovery changed calls: whole=%#v filtered=%#v", whole, filtered)
	}
}

func TestSummaryFormFunctionFilterFallsBackAcrossSkipRegions(t *testing.T) {
	project, root := formProjectFixture(t, map[string]string{"skip.ERB": "@PLAIN\nSKIPSTART\n@FORM\nCALLFORM TARGET\nSKIPEND\n"})
	path := filepath.Join(root, "skip.ERB")
	source := project.sources[path]
	filter, ok := project.SummaryFormFunctionFilter(path, source)
	if ok || filter != nil {
		t.Fatalf("SKIP region unexpectedly filtered: %#v, %v", filter, ok)
	}
}
