package frontend

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestStrCSVDoesNotCreateReverseNames(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "STR,100\nJUEL,100\n",
		"Str.csv":          "0,SAME\n1,SAME\n",
		"Juel.csv":         "0,SAME\n1,SAME\n",
	})
	_, aliases, candidates := loadCSVFacts(root)
	if len(candidates) != 0 || aliases["STR"] != nil || aliases["JUEL"] != nil {
		t.Fatalf("candidates = %#v, aliases = %#v", candidates, aliases)
	}
}

func TestStrNameCSVProvidesReverseNames(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "STR,100\n",
		"StrName.csv":      "1,NAME\n",
	})
	_, aliases, candidates := loadCSVFacts(root)
	if len(candidates) != 0 || aliases["STR"]["NAME"] != 1 || aliases["STRNAME"] != nil {
		t.Fatalf("candidates = %#v, aliases = %#v", candidates, aliases)
	}
}

func TestCSVNameTableUsesRuntimeBoundWhenVariableSizeIsAbsent(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Cflag.csv": "9,KNOWN\n",
	})
	aliases := loadCSVAliases(root, map[string][]int{}, func(string, int, string, string) {})
	if aliases["CFLAG"]["KNOWN"] != 9 {
		t.Fatalf("fallback CFLAG aliases = %#v", aliases)
	}
}

func TestCSVAliasesAndNameTablesShareDecodedSource(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "1,NAME\n"})
	sizes, aliases, candidates, reader := loadCSVFactsWithRenameReader(root, "common", false, false)
	if len(candidates) != 0 || aliases["FLAG"]["NAME"] != 1 {
		t.Fatalf("sizes=%#v aliases=%#v candidates=%#v", sizes, aliases, candidates)
	}
	tables := loadCSVNameTablesWithReader(root, sizes, nil, reader)
	if table, ok := tables.TableWithSuffix("FLAG", 0, false); !ok || table.Indices[1] != "NAME" {
		t.Fatalf("name table = %#v, ok=%v", table, ok)
	}
	if len(reader.sources) != 1 {
		t.Fatalf("decoded source count = %d, want 1", len(reader.sources))
	}
}

func TestCSVNameBoundsHonorOverridesWithTrailingEmptyFields(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,19000,;comment\nTRAINNAME,1500\n",
		"Flag.csv":         "15001,NAMED\n",
		"Train.csv":        "1200,COMMAND\n",
	})
	_, aliases, candidates := loadCSVFacts(root)
	if len(candidates) != 0 || aliases["FLAG"]["NAMED"] != 15001 || aliases["TRAIN"]["COMMAND"] != 1200 {
		t.Fatalf("aliases=%#v candidates=%#v", aliases, candidates)
	}
}

func TestVariableSizeRejectsInvalidRowsWithoutReplacingPreviousValue(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,100\nFLAG,1\nRANDDATA,4\nRANDDATA,-1\n",
	})
	issues := 0
	sizes := loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA140" {
			issues++
		}
	})
	if issues != 3 || len(sizes["FLAG"]) != 1 || sizes["FLAG"][0] != 100 {
		t.Fatalf("sizes=%#v issues=%d", sizes, issues)
	}
	if _, forbidden := sizes["RANDDATA"]; forbidden {
		t.Fatalf("calculated RANDDATA retained invalid size: %#v", sizes)
	}
}

func TestVariableSizeDoesNotStripInlineComments(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,100 ; comment\n"})
	issues := 0
	sizes := loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA140" {
			issues++
		}
	})
	if issues != 1 || len(sizes) != 0 {
		t.Fatalf("sizes=%#v issues=%d", sizes, issues)
	}
}

func TestVariableSizeReadsCRSeparatedRows(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,100\rTFLAG,200\r",
	})
	sizes := loadVariableSizes(root, func(string, int, string, string) {})
	if len(sizes["FLAG"]) != 1 || sizes["FLAG"][0] != 100 || len(sizes["TFLAG"]) != 1 || sizes["TFLAG"][0] != 200 {
		t.Fatalf("sizes=%#v", sizes)
	}
}

func TestVariableSizeReadsContinuationRows(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "{\nFLAG,100\n}\n"})
	sizes := loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if got := sizes["FLAG"]; len(got) != 1 || got[0] != 100 {
		t.Fatalf("continuation variable size = %#v", sizes)
	}
}

func TestVariableSizeRetainsRowsBeforeMalformedContinuation(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,200\n{\nFLAG,100\n"})
	reader := newCSVSourceReader("emuera-em")
	sizes := loadVariableSizesWithReader(root, func(string, int, string, string) {}, reader)
	if got := sizes["FLAG"]; len(got) != 1 || got[0] != 200 {
		t.Fatalf("partial variable size = %#v", sizes)
	}
}

func TestRuntimeCSVNumericFieldsRejectUnicodeLeadingWhitespace(t *testing.T) {
	for _, test := range []struct {
		name       string
		field      string
		wantLoaded bool
		wantIssues int
	}{
		{name: "ascii leading space", field: " 100", wantLoaded: true, wantIssues: 0},
		{name: "ascii leading tab", field: "\t100", wantLoaded: true, wantIssues: 0},
		{name: "ascii trailing space", field: "100 ", wantLoaded: true, wantIssues: 0},
		{name: "NBSP leading", field: "\u00a0100", wantIssues: 1},
		{name: "fullwidth leading", field: "\u3000100", wantIssues: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := csvFixture(t, map[string]string{
				"VariableSize.csv": "FLAG," + test.field + "\n",
			})
			issues := 0
			sizes := loadVariableSizes(root, func(_ string, _ int, code, _ string) {
				if code == "ERA140" {
					issues++
				}
			}, "emuera-em")
			_, loaded := sizes["FLAG"]
			if loaded != test.wantLoaded || issues != test.wantIssues {
				t.Fatalf("field %q sizes=%#v issues=%d", test.field, sizes, issues)
			}
		})
	}
}

func TestRuntimeCSVLinePrefixDoesNotStripNBSP(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "\u00a00,NAME\n"})
	issues := 0
	reader := newCSVSourceReader("emuera-em")
	aliases := loadCSVAliasesWithReader(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, reader)
	if issues != 1 {
		t.Fatalf("NBSP-prefixed row aliases=%#v issues=%d", aliases, issues)
	}
	if _, ok := aliases["FLAG"]["NAME"]; ok {
		t.Fatalf("NBSP-prefixed row was accepted: %#v", aliases["FLAG"])
	}
}

func TestCSVNameTablesReportEmptyIndices(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": ",EMPTY\n; comment\n\n0,OK\n",
	})
	issues := 0
	LoadCSVNameTables(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 1 {
		t.Fatalf("empty CSV index diagnostics = %d", issues)
	}
}

func TestAliasFilesReportEmptyIndices(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "0,NAME\n",
		"Flag.als": ",EMPTY\n; comment\n\n0,ALIAS\n",
	})
	issues := 0
	loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 1 {
		t.Fatalf("empty ALS index diagnostics = %d", issues)
	}
}

func TestERDNameTablesReportEmptyIndices(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), ",EMPTY\n; comment\n\n0,OK\n")
	issues := 0
	line := 0
	testERDNameTables(root, true, func(_ string, currentLine int, code, _ string) {
		if code == "ERA160" {
			issues++
			line = currentLine
		}
	}, "emuera-em")
	if issues != 1 || line != 1 {
		t.Fatalf("empty ERD index diagnostics = %d line=%d", issues, line)
	}
}

func TestRuntimeCSVLinePrefixHonorsFullSpacePolicy(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "\ufeff　0,NAME\n"})
	for _, test := range []struct {
		name       string
		fullSpace  model.TriState
		wantLoaded bool
	}{
		{name: "enabled", fullSpace: model.TriEnabled, wantLoaded: true},
		{name: "disabled", fullSpace: model.TriDisabled, wantLoaded: false},
		{name: "unknown", fullSpace: model.TriUnknown, wantLoaded: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := newCSVSourceReader("emuera-em")
			reader.fullSpace = test.fullSpace
			sizes := map[string][]int{}
			aliases := loadCSVAliasesWithReader(root, sizes, func(string, int, string, string) {}, reader)
			_, loaded := aliases["FLAG"]["NAME"]
			if loaded != test.wantLoaded {
				t.Fatalf("fullSpace=%v aliases=%#v", test.fullSpace, aliases)
			}
		})
	}
}

func TestRuntimeERDLinePrefixDoesNotStripNBSP(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), "\u00a00,NAME\n")
	issues := 0
	tables := testERDNameTables(root, true, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	table, ok := tables.TableWithSuffix("TABLE", 1, false)
	if !ok || issues != 1 {
		t.Fatalf("NBSP-prefixed ERD table=%#v ok=%v issues=%d", table, ok, issues)
	}
	if _, ok := table.Lookup("NAME"); ok {
		t.Fatalf("NBSP-prefixed ERD row was accepted: %#v", table)
	}
}

func TestAnalyzeCSVLinePrefixFollowsFullSpaceSetting(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "　0,NAME\n",
	})
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Whitespace includes full-width space:NO\n")
	writeFrontendFile(t, filepath.Join(root, "main.erb"), "@MAIN\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := result.Project.LoaderFacts().Aliases["FLAG"]["NAME"]; ok {
		t.Fatalf("disabled full-space row was accepted: %#v", result.Project.LoaderFacts().Aliases["FLAG"])
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA160" {
			return
		}
	}
	t.Fatalf("disabled full-space row did not produce ERA160: %#v", result.Candidates)
}

func TestAnalyzeCSVLinePrefixUnknownDoesNotPublishFactsOrWarnings(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "\ufeff　0,NAME\n",
	})
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Whitespace includes full-width space:NO\n")
	writeFrontendFile(t, filepath.Join(root, "main.erb"), "@MAIN\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := result.Project.LoaderFacts().Aliases["FLAG"]["NAME"]; ok {
		t.Fatalf("unknown full-space row was accepted: %#v", result.Project.LoaderFacts().Aliases["FLAG"])
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA160" {
			t.Fatalf("unknown full-space policy produced ERA160: %#v", result.Candidates)
		}
	}
}

func TestAnalyzeSeparatesForbiddenVariableFromBounds(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,-1\nFLAG,1\n",
		"Flag.csv":         "0,NAME\n",
		"main.erb":         "@MAIN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	if !facts.Forbidden["FLAG"] {
		t.Fatalf("forbidden facts = %#v", facts)
	}
	if _, bounded := facts.Bounds["FLAG"]; bounded {
		t.Fatalf("forbidden variable leaked into bounds: %#v", facts.Bounds)
	}
	var disabled int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA158" {
			if candidate.Message != "CSV name table FLAG is disabled" {
				t.Fatalf("forbidden name table produced a bound diagnostic: %#v", result.Candidates)
			}
			disabled++
		}
	}
	if disabled != 1 {
		t.Fatalf("disabled name table diagnostic count = %d: %#v", disabled, result.Candidates)
	}
}

func TestVariableSizeUsesRuntimeRankAndProductLimits(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "DE,2,3\nDE,1001,1000\nTA,100,100,1001\n",
	})
	issues := 0
	sizes := loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA140" {
			issues++
		}
	})
	if issues != 2 || len(sizes["DE"]) != 2 || sizes["DE"][0] != 2 || sizes["DE"][1] != 3 {
		t.Fatalf("sizes=%#v issues=%d", sizes, issues)
	}
}

func TestVariableSizeUsesRuntimeNamesAndReconcilesPairs(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "flag,100\n",
	})
	issues := 0
	sizes := loadVariableSizes(root, func(string, int, string, string) { issues++ }, "emuera-em")
	if issues != 1 {
		t.Fatalf("case-sensitive VariableSize diagnostics = %d, want 1", issues)
	}
	if _, ok := sizes["FLAG"]; ok {
		t.Fatalf("lowercase modern variable unexpectedly changed FLAG: %#v", sizes)
	}

	root = csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAGNAME,200\nITEMPRICE,100\nITEMNAME,200\n",
	})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["FLAGNAME"][0] != 200 || sizes["FLAG"][0] != 200 {
		t.Fatalf("FLAG pair was not reconciled: %#v", sizes)
	}
	if sizes["ITEMPRICE"][0] != 200 || sizes["ITEMNAME"][0] != 200 {
		t.Fatalf("ITEM pair was not reconciled in source order: %#v", sizes)
	}

	root = csvFixture(t, map[string]string{"VariableSize.csv": "ITEMNAME,200\nITEMPRICE,100\n"})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["ITEMPRICE"][0] != 100 || sizes["ITEMNAME"][0] != 100 {
		t.Fatalf("ITEM pair ignored final runtime assignment: %#v", sizes)
	}

	root = csvFixture(t, map[string]string{"VariableSize.csv": "ITEMPRICE,100\nITEMNAME,200\nITEMPRICE,100\n"})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["ITEMPRICE"][0] != 100 || sizes["ITEMNAME"][0] != 100 {
		t.Fatalf("ITEM pair ignored a repeated final assignment: %#v", sizes)
	}
}

func TestLegacyCultureAmbiguousVariableSizeNamesStayUnknown(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "ITEMPRICE,100\nitemprice,200\nITEMNAME,200\nflag,100\n",
		"main.erb":         "@MAIN\nPRINTV ITEMPRICE:150\nPRINTV FLAG:150\nRETURN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "emuera-1824"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	for _, name := range []string{"ITEMPRICE", "ITEMNAME"} {
		if !facts.Unknown[name] {
			t.Fatalf("culture-sensitive %s was not marked unknown: %#v", name, facts)
		}
		if _, bounded := facts.Bounds[name]; bounded {
			t.Fatalf("culture-sensitive %s retained a bound: %#v", name, facts.Bounds)
		}
	}
	if facts.Bounds["FLAG"][0] != 100 {
		t.Fatalf("culture-stable FLAG bound = %#v", facts.Bounds["FLAG"])
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA137" && strings.Contains(candidate.Message, "ITEMPRICE") {
			t.Fatalf("ambiguous ITEMPRICE produced a bound diagnostic: %#v", candidate)
		}
	}
}

func TestLegacyCultureStableVariableSizeNameStillBounds(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "ITEMPRICE,100\n",
	})
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@MAIN\nPRINTV ITEMPRICE:150\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-1824"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Project.LoaderFacts().VariableSizeFacts.Unknown["ITEMPRICE"] {
		t.Fatal("uppercase ITEMPRICE was marked culture-ambiguous")
	}
	if got := result.Project.LoaderFacts().VariableSizeFacts.Bounds["ITEMPRICE"]; len(got) != 1 || got[0] != 100 {
		t.Fatalf("stable ITEMPRICE bound = %#v, candidates=%#v", got, result.Candidates)
	}
}

func TestLegacyCultureAmbiguityDoesNotHideUnknownVariableRows(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "invalid,100\n"})
	issues := 0
	loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA140" {
			issues++
		}
	}, "emuera-1824")
	if issues != 1 {
		t.Fatalf("unknown legacy VariableSize row diagnostics = %d", issues)
	}
}

func TestCommonVariableSizeCaseConflictStaysUnknown(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "flag,100\n",
		"main.erb":         "@MAIN\nRETURN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	if !facts.Unknown["FLAG"] {
		t.Fatalf("case-conflicting common size was not marked unknown: %#v", facts)
	}
	if _, ok := facts.Bounds["FLAG"]; ok {
		t.Fatalf("case-conflicting common size became a definite bound: %#v", facts)
	}
}

func TestCommonVariableSizePairConflictDoesNotSynthesizeMainBound(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "flag,100\nFLAGNAME,200\n",
		"main.erb":         "@MAIN\nRETURN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	if !facts.Unknown["FLAG"] {
		t.Fatalf("case-conflicting pair was not marked unknown: %#v", facts)
	}
	if _, ok := facts.Bounds["FLAG"]; ok {
		t.Fatalf("case-conflicting pair synthesized a FLAG bound: %#v", facts.Bounds)
	}
}

func TestCommonVariableSizePairConflictInvalidatesBothBounds(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "ITEMPRICE,100\nitemname,200\n",
		"main.erb":         "@MAIN\nRETURN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	if !facts.Unknown["ITEMPRICE"] || !facts.Unknown["ITEMNAME"] {
		t.Fatalf("case-conflicting ITEM pair was not invalidated together: %#v", facts)
	}
	if _, ok := facts.Bounds["ITEMPRICE"]; ok {
		t.Fatalf("ambiguous ITEMPRICE bound remained definite: %#v", facts.Bounds)
	}
}

func TestVariableSizeReconcilesPalamJuelAndName(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "PALAM,100\nPALAMNAME,300\n",
	})
	sizes := loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["PALAM"][0] != 100 || sizes["JUEL"][0] != 300 || sizes["PALAMNAME"][0] != 300 {
		t.Fatalf("PALAM/JUEL/PALAMNAME sizes = %#v", sizes)
	}

	root = csvFixture(t, map[string]string{"VariableSize.csv": "PALAMNAME,100\n"})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["PALAM"][0] != 100 || sizes["PALAMNAME"][0] != 200 {
		t.Fatalf("PALAMNAME-only reconciliation = %#v", sizes)
	}

	root = csvFixture(t, map[string]string{
		"VariableSize.csv": "PALAM,-1\n",
		"Palam.csv":        "150,NAME\n",
	})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["PALAM"][0] != 0 || sizes["PALAMNAME"][0] != 200 {
		t.Fatalf("PALAM-forbidden reconciliation = %#v", sizes)
	}
	aliases := loadCSVAliases(root, sizes, func(string, int, string, string) {}, "emuera-em")
	if aliases["PALAM"]["NAME"] != 150 {
		t.Fatalf("PALAMNAME remained blocked by PALAM prohibition: %#v", aliases["PALAM"])
	}
}

func TestVariableSizePalamIndependentDefaults(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         map[string]int
	}{
		{"reconcile", "JUEL,100\nPALAMNAME,150\n", map[string]int{"PALAM": 150, "JUEL": 150, "PALAMNAME": 150}},
		{"explicit", "PALAM,150\nJUEL,150\nPALAMNAME,150\n", map[string]int{"PALAM": 150, "JUEL": 150, "PALAMNAME": 150}},
		{"abort", "JUEL,100\nPALAMNAME,150\n{\n", map[string]int{"PALAM": 100, "JUEL": 100, "PALAMNAME": 150}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := csvFixture(t, map[string]string{"VariableSize.csv": test.source})
			for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
				sizes := loadVariableSizes(root, func(string, int, string, string) {}, engine)
				for name, want := range test.want {
					if len(sizes[name]) != 1 || sizes[name][0] != want {
						t.Errorf("%s: %s = %v, want %d", engine, name, sizes[name], want)
					}
				}
			}
		})
	}
}

func TestPalamCSVUsesReconciledSize(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "JUEL,100\nPALAMNAME,150\n", "PALAM.CSV": "149,IN\n150,OUT\n"})
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		_, aliases, candidates := loadCSVFacts(root, engine)
		outside := 0
		for _, candidate := range candidates {
			if candidate.Code == "ERA158" {
				outside++
			}
		}
		if aliases["PALAM"]["IN"] != 149 || len(aliases["PALAM"]) != 1 || outside != 1 {
			t.Errorf("%s: aliases=%v candidates=%v", engine, aliases, candidates)
		}
	}
}

func TestStrCSVUsesIndependentSize(t *testing.T) {
	for _, test := range []struct {
		name, source string
		outside      int
	}{
		{"name only", "STRNAME,100\n", 0},
		{"main and name", "STR,100\nSTRNAME,200\n", 2},
		{"main only", "STR,100\n", 2},
		{"default", "", 0},
		{"aborted name", "STRNAME,100\n{\n", 0},
		{"aborted main", "STR,100\n{\n", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := csvFixture(t, map[string]string{"VariableSize.csv": test.source, "STR.CSV": "100,MID\n199,END\n"})
			for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
				_, _, candidates := loadCSVFacts(root, engine)
				outside := 0
				for _, candidate := range candidates {
					if candidate.Code == "ERA158" {
						outside++
					}
				}
				if outside != test.outside {
					t.Errorf("%s: got %d out-of-bounds diagnostics, want %d: %v", engine, outside, test.outside, candidates)
				}
			}
		})
	}
}

func TestVariableSizeReconcilesCDFLAGDimensions(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "CDFLAGNAME1,200\nCDFLAGNAME2,300\n"})
	sizes := loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if got := sizes["CDFLAG"]; len(got) != 2 || got[0] != 200 || got[1] != 300 {
		t.Fatalf("name-only CDFLAG dimensions = %#v", sizes)
	}

	root = csvFixture(t, map[string]string{"VariableSize.csv": "CDFLAG,2,3\n"})
	sizes = loadVariableSizes(root, func(string, int, string, string) {}, "emuera-em")
	if sizes["CDFLAGNAME1"][0] != 2 || sizes["CDFLAGNAME2"][0] != 3 {
		t.Fatalf("main-only CDFLAG dimensions = %#v", sizes)
	}
}

func TestVariableSizeRejectsInvalidCDFLAGReconciliation(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "CDFLAG,200,300\nCDFLAGNAME1,200\nCDFLAGNAME2,400\n",
		"main.erb":         "@MAIN\nRETURN\n",
	})
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	for _, name := range []string{"CDFLAG", "CDFLAGNAME1", "CDFLAGNAME2"} {
		if !facts.Unknown[name] {
			t.Fatalf("invalid CDFLAG %s was not marked unknown: %#v", name, facts)
		}
		if _, ok := facts.Bounds[name]; ok {
			t.Fatalf("invalid CDFLAG %s remained bounded: %#v", name, facts.Bounds)
		}
	}
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA140" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("invalid CDFLAG diagnostic count = %d, candidates=%#v", count, result.Candidates)
	}
}

func TestVariableSizeRejectsOversizedCDFLAGNameProduct(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "CDFLAGNAME1,1000\nCDFLAGNAME2,1001\n"})
	issues := 0
	sizes := loadVariableSizes(root, func(string, int, string, string) { issues++ }, "emuera-em")
	if issues != 1 || len(sizes) != 0 {
		t.Fatalf("oversized CDFLAG names = sizes:%#v issues:%d", sizes, issues)
	}
}

func TestCSVNameLoaderUsesFinalRowsBeforeReverseMapping(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,6\n",
		"Flag.csv":         "5,ALIAS\n1,ALIAS\n5,REPLACED\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, loadVariableSizes(root, func(string, int, string, string) {}), func(_ string, _ int, code string, _ string) {
		if code == "ERA160" {
			issues++
		}
	})
	if issues != 1 {
		t.Fatalf("unexpected duplicate CSV diagnostics = %d", issues)
	}
	if aliases["FLAG"]["ALIAS"] != 1 || aliases["FLAG"]["REPLACED"] != 5 {
		t.Fatalf("final CSV aliases = %#v", aliases["FLAG"])
	}
}

func TestCSVNameLoaderRetainsRowsBeforeMalformedContinuation(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "1,NAME\n{\n2,LATE\n"})
	reader := newCSVSourceReader("emuera-em")
	tables := loadCSVNameTablesWithReader(root, nil, nil, reader)
	table, ok := tables.TableWithSuffix("FLAG", 0, false)
	if !ok || table.Ambiguous || table.Indices[1] != "NAME" || table.Indices[2] != "" || len(table.Sources) != 1 {
		t.Fatalf("partial CSV name table = %#v, ok=%v", table, ok)
	}
}

func TestCSVAliasLoaderRetainsRowsBeforeMalformedContinuation(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "1,NAME\n{\n2,LATE\n"})
	reader := newCSVSourceReader("emuera-em")
	aliases := loadCSVAliasesWithReader(root, nil, nil, reader)
	if aliases["FLAG"]["NAME"] != 1 {
		t.Fatalf("partial CSV aliases = %#v", aliases)
	}
	if _, ok := aliases["FLAG"]["LATE"]; ok {
		t.Fatalf("malformed continuation row survived = %#v", aliases["FLAG"])
	}
}

func TestCSVNamesPreserveRuntimeSpellingAndWhitespace(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1, MiXeD  \n",
	})
	aliases := loadCSVAliases(root, nil, func(string, int, string, string) {})
	if _, ok := aliases["FLAG"]["MIXED"]; ok {
		t.Fatalf("CSV name was folded: %#v", aliases["FLAG"])
	}
	if got := aliases["FLAG"][" MiXeD  "]; got != 1 {
		t.Fatalf("CSV name spelling = %#v", aliases["FLAG"])
	}
	tables := LoadCSVNameTables(root, nil, nil)
	table, ok := tables.TableWithSuffix("FLAG", 0, false)
	if !ok || !table.CaseSensitive {
		t.Fatalf("CSV name table = %#v", table)
	}
	if got, ok := table.Lookup(" MiXeD  "); !ok || got != 1 {
		t.Fatalf("CSV table lookup = %d, %v (%#v)", got, ok, table)
	}
}

func TestCSVNameRowsRejectMalformedAndReplaceDuplicateIndex(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "bad,NAME\n1\n2,OLD\n2,NEW\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 3 || aliases["FLAG"]["NEW"] != 2 {
		t.Fatalf("aliases=%#v issues=%d", aliases, issues)
	}
	if _, ok := aliases["FLAG"]["OLD"]; ok {
		t.Fatalf("replaced CSV name survived: %#v", aliases["FLAG"])
	}
}

func TestCSVAliasMalformedRowsRetainValidFacts(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1,NAME\n",
		"Flag.ALS": "2,ALIAS\nbad,BROKEN\n3,OTHER\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 1 || aliases["FLAG"]["NAME"] != 1 || aliases["FLAG"]["ALIAS"] != 2 || aliases["FLAG"]["OTHER"] != 3 {
		t.Fatalf("aliases=%#v issues=%d", aliases, issues)
	}
	if _, ok := aliases["FLAG"]["BROKEN"]; ok {
		t.Fatalf("malformed ALS fact survived: %#v", aliases["FLAG"])
	}
}

func TestCSVCommentCRLFAndEmptyNameFollowRuntimeRows(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "; comment\r\n1, MiXeD  \r\n1,\r\n",
	})
	aliases := loadCSVAliases(root, nil, func(string, int, string, string) {})
	if _, ok := aliases["FLAG"][" MiXeD  "]; ok {
		t.Fatalf("replaced CSV name survived: %#v", aliases["FLAG"])
	}
	if _, ok := aliases["FLAG"]["MIXED"]; ok {
		t.Fatalf("CSV name was folded: %#v", aliases["FLAG"])
	}
	table, ok := LoadCSVNameTables(root, nil, nil).TableWithSuffix("FLAG", 0, false)
	name, found := table.Indices[1]
	if !ok || !found || name != "" {
		t.Fatalf("CSV empty row = %#v", table)
	}
}

func TestCSVDuplicateAliasAbortsAtDuplicateAndKeepsPriorRows(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1,NAME\n",
		"Flag.ALS": "2,GOOD\n3,GOOD\n4,LATE\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 1 || aliases["FLAG"]["GOOD"] != 2 {
		t.Fatalf("aliases=%#v issues=%d", aliases, issues)
	}
	if _, ok := aliases["FLAG"]["LATE"]; ok {
		t.Fatalf("ALS rows after duplicate were loaded: %#v", aliases["FLAG"])
	}
}

func TestCSVDuplicateAliasIndexWarnsButContinues(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1,NAME\n",
		"Flag.ALS": "2,FIRST\n2,SECOND\n3,THIRD\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 1 || aliases["FLAG"]["FIRST"] != 2 || aliases["FLAG"]["SECOND"] != 2 || aliases["FLAG"]["THIRD"] != 3 {
		t.Fatalf("aliases=%#v issues=%d", aliases, issues)
	}
}

func TestCSVDuplicateAliasReportsIndexBeforeAliasAndStops(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1,NAME\n",
		"Flag.ALS": "2,\n2,\n3,LATE\n",
	})
	issues := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	}, "emuera-em")
	if issues != 2 {
		t.Fatalf("duplicate empty alias diagnostics = %d", issues)
	}
	if _, ok := aliases["FLAG"]["LATE"]; ok {
		t.Fatalf("ALS rows after empty alias duplicate were loaded: %#v", aliases["FLAG"])
	}
}

func TestCSVAliasesAreEmueraOnly(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "1,BASE\n",
		"Flag.ALS": "2,ALIAS\nbad,BROKEN\n",
	})
	for _, engine := range []string{"common", "emuera-1824"} {
		candidates := 0
		aliases := loadCSVAliases(root, nil, func(string, int, string, string) { candidates++ }, engine)
		_, hasAlias := aliases["FLAG"]["ALIAS"]
		if aliases["FLAG"]["BASE"] != 1 || hasAlias || candidates != 0 {
			t.Fatalf("engine=%s aliases=%#v candidates=%d", engine, aliases, candidates)
		}
	}
	candidates := 0
	aliases := loadCSVAliases(root, nil, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			candidates++
		}
	}, "emuera-em")
	if aliases["FLAG"]["BASE"] != 1 || aliases["FLAG"]["ALIAS"] != 2 || candidates != 1 {
		t.Fatalf("engine=emuera-em aliases=%#v candidates=%d", aliases, candidates)
	}
}

func TestCSVAliasesIncludeEmueraCustomTables(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"TABLE.csv":   "0,ONE\n",
		"TABLE.als":   "0,ALIAS\n",
		"TABLE@1.csv": "0,ONE1\n",
		"TABLE@1.als": "0,ALIAS1\n",
		"TABLE@2.csv": "0,ONE2\n",
		"TABLE@2.als": "0,CROSSDIM\n",
	})
	aliases := loadCSVAliases(root, nil, func(string, int, string, string) {}, "emuera-em")
	for table, name := range map[string]string{"TABLE": "ALIAS", "TABLE@1": "ALIAS1", "TABLE@2": "CROSSDIM"} {
		if index, ok := aliases[table][name]; !ok || index != 0 {
			t.Fatalf("custom CSV aliases = %#v", aliases)
		}
	}
	for _, engine := range []string{"common", "emuera-1824"} {
		aliases := loadCSVAliases(root, nil, func(string, int, string, string) {}, engine)
		for _, table := range []string{"TABLE", "TABLE@1", "TABLE@2"} {
			if aliases[table] != nil {
				t.Fatalf("engine=%s custom aliases = %#v", engine, aliases)
			}
		}
	}
}

func TestCSVAliasesHonorERDSettingForCustomTables(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv":  "0,BUILTIN\n",
		"Flag.als":  "0,BUILTIN_ALIAS\n",
		"TABLE.csv": "0,ONE\n",
		"TABLE.als": "0,ALIAS\n",
	})
	for _, test := range []struct {
		name     string
		erd      bool
		hasTable bool
	}{
		{name: "disabled", erd: false, hasTable: false},
		{name: "enabled", erd: true, hasTable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := newCSVSourceReader("emuera-em")
			reader.erdEnabled = test.erd
			aliases := loadCSVAliasesWithReader(root, nil, func(string, int, string, string) {}, reader)
			index, hasTable := aliases["TABLE"]["ALIAS"]
			if hasTable != test.hasTable || hasTable && index != 0 {
				t.Fatalf("custom aliases = %#v, want enabled=%v", aliases["TABLE"], test.hasTable)
			}
			if index, ok := aliases["FLAG"]["BUILTIN_ALIAS"]; !ok || index != 0 {
				t.Fatalf("builtin aliases = %#v", aliases["FLAG"])
			}
		})
	}
}

func TestCSVLoaderUsesCaseInsensitiveRuntimePathsAndRejectsCollisions(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.CSV": "FLAG,101\n",
		"Flag.CSV":         "1,ONE\n",
	})
	if err := os.WriteFile(filepath.Join(root, "CSV", "_Replace.CSV"), []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	sizes := loadVariableSizes(root, func(string, int, string, string) {})
	if dimensions, ok := sizes["FLAG"]; !ok || len(dimensions) != 1 || dimensions[0] != 101 {
		t.Fatalf("mixed-case VariableSize.csv was not loaded: %#v", sizes)
	}
	if tables := LoadCSVNameTables(root, sizes, nil); len(tables.Tables) != 1 {
		t.Fatalf("mixed-case CSV name table count = %d", len(tables.Tables))
	}
	replaceIssues := 0
	checkReplaceCSV(root, func(_ string, _ int, code, _ string) {
		if code == "ERA150" {
			replaceIssues++
		}
	}, "emuera-em")
	if replaceIssues != 1 {
		t.Fatalf("mixed-case _Replace.csv diagnostics = %d", replaceIssues)
	}

	if err := os.Mkdir(filepath.Join(root, "csv"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "csv", "VariableSize.csv"), []byte("FLAG,202\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadVariableSizes(root, func(string, int, string, string) {}); len(got) != 0 {
		t.Fatalf("CSV directory collision produced facts: %#v", got)
	}
}

func TestCSVLoaderReportsDanglingDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("missing", filepath.Join(root, "CSV")); err != nil {
		t.Fatal(err)
	}
	issues := 0
	loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA000" {
			issues++
		}
	})
	if issues != 1 {
		t.Fatalf("dangling CSV directory diagnostics = %d", issues)
	}
}

func TestCSVLoaderIgnoresDirectorySymlinkFiles(t *testing.T) {
	root := t.TempDir()
	csv := filepath.Join(root, "CSV")
	if err := os.Mkdir(csv, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(csv, "VariableSize.csv.dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("VariableSize.csv.dir", filepath.Join(csv, "VariableSize.csv")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(csv, "Flag.csv.dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Flag.csv.dir", filepath.Join(csv, "Flag.csv")); err != nil {
		t.Fatal(err)
	}

	var issues []string
	sizes := loadVariableSizes(root, func(_ string, _ int, code, message string) {
		issues = append(issues, code+":"+message)
	})
	if len(sizes) != 0 || len(issues) != 0 {
		t.Fatalf("directory symlink VariableSize.csv was loaded or reported: sizes=%#v issues=%v", sizes, issues)
	}
	issues = nil
	tables := LoadCSVNameTables(root, nil, func(_ string, _ int, code, message string) {
		issues = append(issues, code+":"+message)
	})
	if len(tables.Tables) != 0 || len(issues) != 0 {
		t.Fatalf("directory symlink name table was loaded or reported: tables=%#v issues=%v", tables.Tables, issues)
	}
}

func TestERDLoadingDoesNotReadIgnoreForExplicitFile(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "main.erb")
	writeTestSource(t, main)
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "TABLE.ERD"), []byte("0,KEEP\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckignore"), []byte("ERB/TABLE.ERD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadERDNameTablesWithReader(main, true, nil, nil, newCSVSourceReader("emuera-em"))
	if _, ok := got.TableUnqualified("TABLE"); !ok {
		t.Fatalf("explicit-file ERD load was affected by .eracheckignore: %#v", got.Tables)
	}
}

func TestAnalyzeReportsExistingRuntimeTableReadErrors(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "CSV", "bad"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"_Rename.csv", "_Replace.csv"} {
		if err := os.Symlink("bad", filepath.Join(root, "CSV", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("missing", filepath.Join(root, "CSV", "Flag.ALS")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "Flag.csv"), []byte("0,NAME\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use _Rename.csv file:YES\nUse _Replace.csv file:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"Flag.ALS": false, "_Rename.csv": false, "_Replace.csv": false,
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" {
			if _, ok := want[filepath.Base(candidate.At.File)]; ok {
				want[filepath.Base(candidate.At.File)] = true
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("missing ERA000 for %s: %#v", name, result.Candidates)
		}
	}
}

func TestLoadRenameTableAppliesOnlyCompleteTokens(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"_Rename.csv": "FLAG:10,Train:無し\n",
	})
	table := LoadRenameTable(root, nil, "emuera-em")
	if got := table.Apply("A [[Train:無し]] B [[TRAIN:無し]] C [[UNKNOWN]] D [[Train:無し"); got != "A FLAG:10 B [[TRAIN:無し]] C [[UNKNOWN]] D [[Train:無し" {
		t.Fatalf("rename result = %q", got)
	}
}

func TestCommonRuntimeCSVDecodeAmbiguityDoesNotPublishVariableSize(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,101 ; α\n"})
	sizes := loadVariableSizes(root, func(string, int, string, string) {})
	if _, ok := sizes["FLAG"]; ok {
		t.Fatalf("ambiguous common CSV published a size: %#v", sizes)
	}
}

func TestAnalyzeRetainsCommonVariableSizeAfterAmbiguousDecode(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,5000\n; α\n"})
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("\ufeff@MAIN\nPRINTV FLAG:2000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts().VariableSizeFacts
	if facts.Unknown["FLAG"] || len(facts.Bounds["FLAG"]) != 1 || facts.Bounds["FLAG"][0] != 5000 {
		t.Fatalf("common VariableSize bound was not retained: %#v", facts)
	}
}

func TestRenameCannotConsumeNextPhysicalLine(t *testing.T) {
	table := model.RenameTable{Entries: map[string]string{"KEY": "1"}}
	for _, newline := range []string{"\n", "\r\n"} {
		source := "[[unfinished" + newline + "[[KEY]]"
		if got := table.Apply(source); got != "[[unfinished"+newline+"1" {
			t.Fatalf("physical line replacement = %q", got)
		}
	}
}

func TestDisabledRenameFileDoesNotEmitRuntimeCandidates(t *testing.T) {
	for _, enabled := range []string{"NO", "YES"} {
		root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,100\n", "_Rename.csv": "FLAG:101,KEY\n"})
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff_Rename.csvを利用する:"+enabled+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := Analyze(Request{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA142"
		}
		if found != (enabled == "YES") {
			t.Fatalf("UseRenameFile=%s candidates=%+v", enabled, result.Candidates)
		}
	}
}

func TestAnalyzeReportsRenameDecodeFailureOnce(t *testing.T) {
	root := csvFixture(t, map[string]string{"_Rename.csv": ""})
	if err := os.WriteFile(filepath.Join(root, "CSV", "_Rename.csv"), []byte{0x81}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff_Rename.csvを利用する:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA142" && candidate.Message == "cannot decode _Rename.csv" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("_Rename.csv decode diagnostics = %d; candidates = %#v", count, result.Candidates)
	}
}

func TestRenameAndReplaceReadPhysicalRows(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,2\n",
		"_Rename.csv":      "{\nFLAG:1,KEY\n}\n",
		"_Replace.csv":     "{\nA,B\n}\n",
	})
	reader := newCSVSourceReader("emuera-em")
	var issues []model.DiagnosticCandidate
	add := func(path string, line int, code, message string) {
		issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line}, Code: code, Message: message})
	}
	table := loadRenameTableWithReader(root, func(path string, line int, code, message string) {
		add(path, line, code, message)
	}, reader)
	checkReplaceCSVWithReader(root, func(path string, line int, code, message string) {
		add(path, line, code, message)
	}, reader)
	reader.reportPendingReadErrors(func(path string, line int, code, message string) {
		add(path, line, code, message)
	})
	if got := table.Apply("[[KEY]]"); got != "FLAG:1" {
		t.Fatalf("physical _Rename rows = %q", got)
	}
	for _, issue := range issues {
		if issue.Code == "ERA159" {
			t.Fatalf("physical config-like CSV emitted logical continuation error: %#v", issue)
		}
	}
}

func TestRenameRowsFollowRuntimeProfilesAndLastDefinition(t *testing.T) {
	root := csvFixture(t, map[string]string{"_Rename.csv": "1,KEY\n2,KEY\n"})
	if got := LoadRenameTable(root, nil).Apply("[[KEY]]"); got != "2" {
		t.Fatalf("duplicate rename = %q", got)
	}
	issues := 0
	LoadRenameTable(root, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			issues++
		}
	})
	if issues != 1 {
		t.Fatalf("duplicate rename diagnostics = %d", issues)
	}
	for _, test := range []struct {
		engine, value string
		known         bool
	}{
		{"emuera-em", `A\,B`, true},
		{"emuera-1824", "A,B", true},
		{"common", `A\,B`, false},
	} {
		value, alias, known := renameRow(`A\,B,KEY`, test.engine)
		if known != test.known || known && (value != test.value || alias != "KEY") {
			t.Fatalf("%s rename = %q, %q, %v", test.engine, value, alias, known)
		}
	}
}

func TestLoadERDNameTablesHonorsEnableAndDimensions(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(filepath.Join(erb, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "Table.ERD"), []byte("0,First\n0,Last\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "Table@1.ERD"), []byte("0,ATONE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "nested", "Table@1.ERD"), []byte("0,ATONE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "nested", "Table@2.ERD"), []byte("1,SECOND\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := testERDNameTables(root, false, nil); len(got.Tables) != 0 {
		t.Fatalf("disabled ERD tables = %#v", got.Tables)
	}
	duplicates := 0
	got := testERDNameTables(root, true, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			duplicates++
		}
	})
	if index, ok := got.Lookup("TABLE", 2, "SECOND"); !ok || index != 1 {
		t.Fatalf("ERD tables = %#v", got.Tables)
	}
	if name, ok := got.TableUnqualified("TABLE"); !ok || name.Indices[0] != "Last" {
		t.Fatalf("unsuffixed ERD table = %#v", name)
	}
	if name, ok := got.TableUnqualified("TABLE"); !ok {
		t.Fatalf("missing unsuffixed ERD table")
	} else if _, exists := name.Names["First"]; exists {
		t.Fatalf("overwritten ERD row retained old name: %#v", name.Names)
	}
	if name, ok := got.TableWithSuffix("TABLE", 1, true); !ok || name.Indices[0] != "ATONE" || !name.CaseSensitive || !name.Ambiguous {
		t.Fatalf("explicit @1 ERD table = %#v", name)
	}
	if _, ok := got.Lookup("TABLE", 1, "ATONE"); ok {
		t.Fatalf("ambiguous explicit @1 ERD table remained usable")
	}
	if duplicates != 2 {
		t.Fatalf("duplicate ERD diagnostics = %d", duplicates)
	}
	directPath := filepath.Join(erb, "main.erb")
	writeTestSource(t, directPath)
	direct := testERDNameTables(directPath, true, nil)
	if index, ok := direct.Lookup("TABLE", 2, "SECOND"); !ok || index != 1 {
		t.Fatalf("direct-file ERD lookup = %d, %v", index, ok)
	}
}

func TestLoadERDNameTablesPreservesInlineSemicolonNames(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), "0,NAME ; comment\n")
	table, ok := testERDNameTables(root, true, nil).TableWithSuffix("TABLE", 1, false)
	if !ok || table.Indices[0] != "NAME ; comment" {
		t.Fatalf("ERD table = %#v, ok=%v", table, ok)
	}
}

func TestERDNameTablesHonorExcludes(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(filepath.Join(erb, "patch"), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, source := range map[string]string{
		filepath.Join(erb, "TABLE.ERD"):          "0,KEEP\n",
		filepath.Join(erb, "patch", "TABLE.ERD"): "2,DROP\n",
	} {
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := loadERDNameTablesWithReader(root, true, []string{"ERB/patch/**"}, nil, newCSVSourceReader("common"))
	table, ok := got.TableUnqualified("TABLE")
	if !ok || table.Indices[0] != "KEEP" || len(table.Indices) != 1 {
		t.Fatalf("excluded ERD table = %#v, ok=%v", table, ok)
	}
}

func TestERDCSVNameTablesHonorExcludes(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "USER@1.csv"), []byte("0,KEEP\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadERDCSVNameTablesWithReader(root, true, []string{"CSV/USER@1.csv"}, nil, newCSVSourceReader("common"))
	if len(got.Tables) != 0 {
		t.Fatalf("excluded ERD CSV table = %#v", got.Tables)
	}
}

func TestAnalyzeThreadsExcludesIntoERDLoading(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ERB", "patch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@MAIN\n#DIM GLOBAL TABLE,1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "patch", "TABLE.ERD"), []byte("2,DROP\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root, Engine: "emuera-em", Excludes: []string{"ERB/patch/**"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Project.LoaderFacts().ERDNameTables.Tables) != 0 {
		t.Fatalf("excluded ERD tables = %#v", result.Project.LoaderFacts().ERDNameTables.Tables)
	}
}

func TestLoadERDNameTablesKeepsDecodeFailuresAmbiguousAcrossFiles(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(filepath.Join(erb, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "A.ERD"), []byte{0xff, 0xfe, 0x41}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "nested", "A.ERD"), []byte("0,NAME\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	decodeFailures := 0
	got := testERDNameTables(root, true, func(_ string, _ int, code, _ string) {
		if code == "ERA158" {
			decodeFailures++
		}
	})
	table, ok := got.TableUnqualified("A")
	if !ok || !table.Ambiguous || len(table.Sources) != 1 {
		t.Fatalf("decode-failed ERD table = %#v", table)
	}
	if _, ok := table.Lookup("NAME"); ok {
		t.Fatalf("malformed ERD supplied an exact name: %#v", table)
	}
	if decodeFailures != 1 {
		t.Fatalf("decode failure diagnostics = %d", decodeFailures)
	}
}

func TestLoadERDNameTablesFollowsDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFrontendFile(t, filepath.Join(outside, "TABLE@1.ERD"), "2,KEY\n")
	if err := os.Symlink("../outside", filepath.Join(root, "ERB", "link")); err != nil {
		t.Fatal(err)
	}
	tables := testERDNameTables(root, true, nil, "emuera-em")
	table, ok := tables.TableWithSuffix("TABLE", 1, true)
	if !ok || table.Ambiguous || table.Indices[2] != "KEY" {
		t.Fatalf("symlink ERD table = %#v, ok=%v", table, ok)
	}
}

func TestLoadERDNameTablesMalformedContinuation(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), "2,KEY\n{\n3,LATE\n")
	tables := testERDNameTables(root, true, nil, "emuera-em")
	table, ok := tables.TableWithSuffix("TABLE", 1, false)
	_, late := table.Indices[3]
	if !ok || table.Ambiguous || table.Indices[2] != "KEY" || late || len(table.Sources) != 1 {
		t.Fatalf("partial ERD table = %#v, ok=%v", table, ok)
	}
	var codes []string
	var line int
	testERDNameTables(root, true, func(_ string, currentLine int, code, _ string) {
		if code == "ERA159" {
			codes = append(codes, code)
			line = currentLine
		}
	})
	if len(codes) != 1 || line != 2 {
		t.Fatalf("continuation diagnostics = %#v line=%d", codes, line)
	}
}

func TestAnalyzeDefersMalformedERDContinuation(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Use ERD:YES\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "global.erh"), "#DIM TABLE,2\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), "2,KEY\n{\n3,LATE\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@MAIN\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA159" && strings.HasSuffix(candidate.At.File, "TABLE.ERD") {
			t.Fatalf("continuation diagnosed before admission: %#v", result.Candidates)
		}
	}
	for _, source := range result.Project.LoaderFacts().UserTableSources {
		if source.PrimaryError != nil && source.PrimaryError.Code == "ERA159" && strings.HasSuffix(source.PrimaryPath, "TABLE.ERD") {
			return
		}
	}
	t.Fatal("missing deferred ERD continuation evidence")
}

func TestLoadERDNameTablesRejectsWhitespaceInBasename(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", " TABLE.ERD"), "0,WRONG\n")
	if _, ok := testERDNameTables(root, true, nil).TableUnqualified("TABLE"); ok {
		t.Fatal("whitespace-prefixed ERD basename was accepted")
	}
}

func TestLoadERDNameTablesUsesContinuationReplacement(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "TABLE.ERD"), "{\n0,KEY\nX\n}\n")
	reader := newCSVSourceReader("emuera-em")
	reader.replacement = "_"
	tables := loadERDNameTablesWithReader(root, true, nil, nil, reader)
	table, ok := tables.TableUnqualified("TABLE")
	if !ok || table.Indices[0] != "KEY_X_" || table.ContinuationReplacement != "_" {
		t.Fatalf("replacement ERD table = %#v, ok=%v", table, ok)
	}
}

func TestLoadERDCSVNameTablesUsesContinuationReplacement(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "USER@1.csv"), []byte("{\n0,KEY\nX\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newCSVSourceReader("emuera-em")
	reader.replacement = "_"
	tables := loadERDCSVNameTablesWithReader(root, true, nil, nil, reader)
	table, ok := tables.TableWithSuffix("USER", 1, true)
	if !ok || table.Indices[0] != "KEY_X_" {
		t.Fatalf("replacement ERD CSV table = %#v, ok=%v", table, ok)
	}
}

func TestLoadERDNameTablesAcceptsCrossFileIndexAliases(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.MkdirAll(filepath.Join(erb, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "Table.ERD"), []byte("0,FIRST\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "nested", "Table.ERD"), []byte("; duplicate below\n0,SECOND\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	duplicates := 0
	got := testERDNameTables(root, true, func(_ string, _ int, code, _ string) {
		if code == "ERA160" {
			duplicates++
		}
	})
	table, ok := got.TableUnqualified("TABLE")
	if !ok || table.Ambiguous || !table.AmbiguousIndices[0] || len(table.Sources) != 2 {
		t.Fatalf("cross-file index aliases = %#v", table)
	}
	if index, ok := table.Lookup("FIRST"); !ok || index != 0 {
		t.Fatalf("cross-file FIRST lookup = %d, %v: %#v", index, ok, table)
	}
	if index, ok := table.Lookup("SECOND"); !ok || index != 0 {
		t.Fatalf("cross-file SECOND lookup = %d, %v: %#v", index, ok, table)
	}
	if _, ok := table.Name(0); ok {
		t.Fatalf("ambiguous reverse lookup retained a name: %#v", table)
	}
	if duplicates != 0 {
		t.Fatalf("cross-file index diagnostics = %d", duplicates)
	}
}

func csvFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "CSV")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestResourceNamesPreserveDotlessI(t *testing.T) {
	root := csvFixture(t, map[string]string{"ıTEM.CSV": "bad,row\n"})
	var issues []string
	LoadCSVNameTables(root, nil, func(_ string, _ int, code, _ string) { issues = append(issues, code) }, "emuera-em")
	if len(issues) != 0 {
		t.Fatalf("unexpected CSV diagnostics: %v", issues)
	}
	erb := filepath.Join(root, "ERB")
	if err := os.Mkdir(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "VıLUES.erd"), []byte("5,Zero\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tables := testERDNameTables(root, true, nil, "emuera-em")
	if _, ok := tables.TableUnqualified("VILUES"); ok {
		t.Fatal("dotless i matched ASCII I")
	}
	if _, ok := tables.Tables[model.NameTableKey{Variable: "VıLUES", Dimension: 1}]; !ok {
		t.Fatalf("missing invariant key: %#v", tables.Tables)
	}
}

func TestMergedERDDuplicateLocationsPreserveNames(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"ERB", "ERB/nested"} {
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "TABLE.erd"), []byte("0, A \n1, B \n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	table, ok := testERDNameTables(root, true, nil, "emuera-em").TableUnqualified("TABLE")
	if !ok {
		t.Fatal("missing table")
	}
	got := map[int]string{}
	for _, candidate := range table.DuplicateCandidates {
		got[candidate.At.Line] = candidate.Message
	}
	if len(got) != 2 || !strings.Contains(got[1], " A ") || !strings.Contains(got[2], " B ") {
		t.Fatalf("duplicate locations: %#v", got)
	}
}

func testERDNameTables(root string, enabled bool, add csvIssue, engines ...string) model.NameTables {
	return loadERDNameTablesWithReader(root, enabled, nil, add, newCSVSourceReader(runtimeEngine(engines)))
}
