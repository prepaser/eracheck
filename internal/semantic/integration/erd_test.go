package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestERDAliasesBindOnlyLoadedGlobalDeclarations(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":           "#DIM TABLE, 3, 3\n",
		"ERB/main.ERB":           "@MAIN\nCALL F(TABLE:Key:0)\n@F(OUT)\n#DIM REF OUT, 0, 0\n",
		"ERB/nested/TABLE@1.ERD": "2,Key\n",
		"ERB/UNUSED.ERD":         "0,duplicate\n1,duplicate\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	if len(loaded.Candidates) != 0 || len(result.Candidates) != 0 {
		t.Fatalf("unbound name table diagnosed: frontend=%#v semantic=%#v", loaded.Candidates, result.Candidates)
	}
	actual := result.Calls[0].Arguments[0].Actual
	if !actual.Exact || actual.Suffix != ":2:0" {
		t.Fatalf("ERD actual = %#v", actual)
	}
}

func TestERDOutOfRangeDuplicateIsNotReportedAsNameDuplicate(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":  "#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":  "@MAIN\nRETURN\n",
		"ERB/TABLE.ERD": "1,DUP\n2,DUP\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var bounds, duplicates int
	for _, candidate := range result.Candidates {
		switch candidate.Code {
		case "ERA158":
			bounds++
		case "ERA160":
			duplicates++
		}
	}
	if bounds != 1 || duplicates != 0 {
		t.Fatalf("ERD bound diagnostics: bounds=%d duplicates=%d candidates=%#v", bounds, duplicates, result.Candidates)
	}
}

func TestERDInRangeDuplicateIndexKeepsWarningAndLastValue(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":  "#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":  "@MAIN\nRETURN\n",
		"ERB/TABLE.ERD": "1,FIRST\n1,SECOND\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	duplicates := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA160" {
			duplicates++
		}
	}
	if duplicates != 1 {
		t.Fatalf("same-source duplicate index diagnostics = %d candidates=%#v", duplicates, result.Candidates)
	}
	table, ok := loaded.Project.LoaderFacts().ERDNameTables.TableUnqualified("TABLE")
	if !ok || table.Indices[1] != "SECOND" {
		t.Fatalf("same-source duplicate index value = %#v", table)
	}
}

func TestERDCrossFileDuplicateIndexNameHasUnknownLocation(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":         "#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":         "@MAIN\nRETURN\n",
		"ERB/TABLE.ERD":        "1,DUP\n",
		"ERB/nested/TABLE.ERD": "1,DUP\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	duplicates := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA160" {
			duplicates++
		}
	}
	if duplicates != 0 {
		t.Fatalf("order-dependent duplicate diagnostics = %d candidates=%#v", duplicates, result.Candidates)
	}
}

func TestERDCrossFileIndexAliasesRemainForwardUsable(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":    "#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":    "@MAIN\nRETURN\n",
		"ERB/A/TABLE.ERD": "1,FIRST\n",
		"ERB/B/TABLE.ERD": "1,SECOND\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range append(append([]model.DiagnosticCandidate{}, loaded.Candidates...), result.Candidates...) {
		if candidate.Code == "ERA160" {
			t.Fatalf("cross-file index alias was diagnosed: %#v", candidate)
		}
	}
	table, ok := result.BoundERDNameTables.TableUnqualified("TABLE")
	if !ok {
		t.Fatal("bound ERD table was not retained")
	}
	for _, name := range []string{"FIRST", "SECOND"} {
		if index, found := table.Lookup(name); !found || index != 1 {
			t.Fatalf("cross-file alias %q = %d, %v; table=%#v", name, index, found, table)
		}
	}
	if _, ok := table.Name(1); ok {
		t.Fatalf("ambiguous reverse alias retained a name: %#v", table)
	}
}

func TestERDBindingUsesEachFilesFinalIndexValue(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":    "#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":    "@MAIN\nRETURN\n",
		"ERB/A/TABLE.ERD": "1,FIRST\n",
		"ERB/B/TABLE.ERD": "1,OLD\n1,NEW\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	duplicates := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA160" {
			duplicates++
		}
	}
	if duplicates != 1 {
		t.Fatalf("same-file replacement diagnostics = %d: %#v", duplicates, result.Candidates)
	}
	table, ok := result.BoundERDNameTables.TableUnqualified("TABLE")
	if !ok {
		t.Fatal("bound ERD table was not retained")
	}
	for _, name := range []string{"FIRST", "NEW"} {
		if index, found := table.Lookup(name); !found || index != 1 {
			t.Fatalf("final cross-file alias %q = %d, %v; table=%#v", name, index, found, table)
		}
	}
	if _, found := table.Lookup("OLD"); found {
		t.Fatalf("replaced same-file alias remained usable: %#v", table)
	}
}

func TestCustomERDCSVOutOfRangeDuplicateIsNotReportedAsNameDuplicate(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH": "#DIM GLOBAL USER,2\n",
		"ERB/main.ERB": "@MAIN\nRETURN\n",
		"CSV/USER.csv": "1,DUP\n2,DUP\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var bounds, duplicates int
	for _, candidate := range result.Candidates {
		switch candidate.Code {
		case "ERA158":
			bounds++
		case "ERA160":
			duplicates++
		}
	}
	if bounds != 1 || duplicates != 0 {
		t.Fatalf("custom CSV bound diagnostics: bounds=%d duplicates=%d candidates=%#v", bounds, duplicates, result.Candidates)
	}
}

func TestExcludedERDTableCannotCreateBoundsDiagnostic(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/main.ERB":        "@MAIN\n#DIM GLOBAL TABLE,1\n",
		"ERB/patch/TABLE.ERD": "2,DROP\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", Excludes: []string{"ERB/patch/**"},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA158" {
			t.Fatalf("excluded ERD table produced a bounds diagnostic: %#v", result.Candidates)
		}
	}
}

func TestERDInvariantFilenameAndDuplicateLocations(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"ERB/vars.ERH":    "#DIM GLOBAL VILUES,2\n#DIM GLOBAL TABLE,2\n",
		"ERB/main.ERB":    "@MAIN\nRETURN\n",
		"ERB/VıLUES.erd":  "5,Zero\n",
		"ERB/A/TABLE.erd": "0, A \n1, B \n",
		"ERB/B/TABLE.erd": "0, A \n1, B \n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	got := map[int]string{}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA158" {
			t.Fatalf("unexpected bound warning: %#v", candidate)
		}
		if candidate.Code == "ERA160" {
			got[candidate.At.Line] = candidate.Message
		}
	}
	if len(got) != 0 {
		t.Fatalf("order-dependent duplicate warnings: %#v", got)
	}
}
