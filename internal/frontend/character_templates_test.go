package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

const templateFactsFormat = "template facts = %#v"
const charaOneFilename = "Chara1.csv"

func TestRuntimeConfigFactsHonorCaseInsensitivePrecedence(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "_FiXeD.CoNfIg"), "\ufeffSPキャラを使用する:NO\nサブディレクトリを検索する:YES\n")
	writeFrontendFile(t, filepath.Join(root, "EmUeRa.CoNfIg"), "\ufeffSPキャラを使用する:YES\nサブディレクトリを検索する:NO\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "_DeFaUlT.CoNfIg"), "\ufeffSPキャラを使用する:YES\nサブディレクトリを検索する:NO\n")
	facts, err := loadRuntimeConfigFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if facts.spCharacters != model.TriDisabled || facts.searchSubdirectories != model.TriEnabled {
		t.Fatalf("facts = %#v", facts)
	}
}

func TestRuntimeConfigFactsKeepConflictUnknown(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "\ufeffSPキャラを使用する:YES\n")
	writeFrontendFile(t, filepath.Join(root, "EMUERA.CONFIG"), "\ufeffSPキャラを使用する:NO\n")
	facts, err := loadRuntimeConfigFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if facts.spCharacters != model.TriUnknown {
		t.Fatalf("SP characters = %v", facts.spCharacters)
	}
}

func TestRuntimeConfigFactsAcceptBooleanSpellingsAndLegacyFiles(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "default.config"), "\ufeff大文字小文字の違いを無視する:YES\nサブディレクトリを検索する:YES\n")
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "\ufeff大文字小文字の違いを無視する:NO\nサブディレクトリを検索する:YES\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "fixed.config"), "\ufeff大文字小文字の違いを無視する:2\nサブディレクトリを検索する:0\n")
	facts, err := loadRuntimeConfigFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if facts.IgnoreCase != model.TriEnabled || facts.SearchSubdirectories != model.TriDisabled {
		t.Fatalf("facts = %#v", facts)
	}
}

func TestRuntimeConfigFactsUseRuntimeDefaults(t *testing.T) {
	facts, err := loadRuntimeConfigFacts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if facts.SearchSubdirectories != model.TriDisabled || facts.SPCharacters != model.TriDisabled || facts.IgnoreCase != model.TriEnabled {
		t.Fatalf("facts = %#v", facts)
	}
}

func TestCharacterTemplateFactsKeepRuntimeDocsBoundary(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara.csv"), "NO,1\nCFLAG,0,0\nENDCHR,1\nNO,2\nCFLAG,0,1\nENDCHR,2\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if !facts.Complete || !facts.DefiniteAll.Contains(1) || facts.DefiniteAll.Contains(2) || !facts.PossibleAll.Contains(1) || facts.PossibleAll.Contains(2) {
		t.Fatalf(templateFactsFormat, facts)
	}
	if facts.DefiniteNormal.Contains(1) || !facts.DefiniteSP.Contains(1) || facts.DefiniteSP.Contains(2) || facts.PossibleSP.Contains(2) {
		t.Fatalf("template kinds = %#v", facts)
	}
}

func TestCharacterTemplatesReadCRSeparatedRows(t *testing.T) {
	records, runtime, ok := parseCharacterTemplates("NO,1\rCFLAG,0,0\r")
	if !ok || len(records) != 1 || records[0].id != 1 || runtime.id != 1 || runtime.kind != characterTemplateNormal {
		t.Fatalf("records=%#v runtime=%#v ok=%v", records, runtime, ok)
	}
}

func TestCharacterTemplateNumberMatchesRuntimeWhitespace(t *testing.T) {
	for _, test := range []struct {
		name       string
		source     string
		wantRecord bool
		wantID     int64
	}{
		{name: "ascii leading", source: "NO, 1\n", wantRecord: true, wantID: 1},
		{name: "unicode leading nbsp", source: "NO,\u00a01\n", wantRecord: false},
		{name: "unicode leading fullwidth", source: "NO,　1\n", wantRecord: false},
		{name: "unicode trailing nbsp", source: "NO,1\u00a0\n", wantRecord: true, wantID: 1},
		{name: "unicode trailing fullwidth", source: "NO,1　\n", wantRecord: true, wantID: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			records, runtime, ok := parseCharacterTemplates(test.source)
			if (len(records) != 0) != test.wantRecord || (test.wantRecord && (!ok || runtime.id != test.wantID)) {
				t.Fatalf("records=%#v runtime=%#v ok=%v", records, runtime, ok)
			}
		})
	}
}

func TestCharacterTemplateParsingHonorsRuntimeHeaderBoundaries(t *testing.T) {
	for _, test := range []struct {
		name        string
		policy      characterTemplateCasePolicy
		source      string
		wantRecord  bool
		wantRuntime bool
	}{
		{"sensitive lowercase", characterTemplateCaseSensitive, "no,1\n", false, false},
		{"insensitive lowercase", characterTemplateCaseInsensitive, "no,1\n", true, true},
		{"leading full width space", characterTemplateCaseInsensitive, "　NO,1\n", true, true},
		{"trailing header space", characterTemplateCaseInsensitive, "NO ,1\n", false, false},
		{"unknown lowercase", characterTemplateCaseUnknown, "no,1\n", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			records, _, runtimeOK := parseCharacterTemplatesWithPolicies(test.source, test.policy, characterTemplateFullSpaceEnabled)
			if (len(records) != 0) != test.wantRecord || runtimeOK != test.wantRuntime {
				t.Fatalf("records=%#v runtimeOK=%v", records, runtimeOK)
			}
		})
	}
}

func TestCharacterTemplateParsingBindsFullSpacePolicy(t *testing.T) {
	source := "　NO,1\nNAME,\u00a0name\n"
	for _, test := range []struct {
		name        string
		policy      characterTemplateFullSpacePolicy
		wantRecord  bool
		wantRuntime bool
	}{
		{"enabled", characterTemplateFullSpaceEnabled, true, true},
		{"disabled", characterTemplateFullSpaceDisabled, false, false},
		{"unknown", characterTemplateFullSpaceUnknown, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			records, _, runtimeOK := parseCharacterTemplatesWithPolicies(source, characterTemplateCaseInsensitive, test.policy)
			if (len(records) != 0) != test.wantRecord || runtimeOK != test.wantRuntime {
				t.Fatalf("records=%#v runtimeOK=%v", records, runtimeOK)
			}
		})
	}
}

func TestAnalyzeBindsCharacterCatalogToIgnoreCase(t *testing.T) {
	for _, test := range []struct {
		name         string
		config       string
		wantDefinite bool
		wantPossible bool
		wantPolicy   model.TriState
	}{
		{"sensitive", "\ufeff大文字小文字の違いを無視する:NO\n", false, false, model.TriDisabled},
		{"insensitive", "\ufeff大文字小文字の違いを無視する:YES\n", true, true, model.TriEnabled},
		{"invalid-after-default", "\ufeff大文字小文字の違いを無視する:MAYBE\n", true, true, model.TriEnabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), test.config)
			writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "no,1\n")
			writeFrontendFile(t, filepath.Join(root, "main.erb"), "@MAIN\nRETURN\n")
			result, err := Analyze(Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			facts := result.Project.LoaderFacts().CharacterTemplates
			catalog := result.Project.LoaderFacts().CharacterCatalog
			if facts.DefiniteAll.Contains(1) != test.wantDefinite || facts.PossibleAll.Contains(1) != test.wantPossible || !catalog.IgnoreCaseKnown || catalog.IgnoreCase != test.wantPolicy {
				t.Fatalf("facts=%#v catalog=%#v", facts, catalog)
			}
		})
	}
}

func TestCharacterTemplateCatalogRetainsOneAuthenticatedSourcePerCandidate(t *testing.T) {
	root := t.TempDir()
	first := "NO,1\nCFLAG,0,0\n"
	second := "NO,2\nCFLAG,0,1\n"
	writeFrontendFile(t, filepath.Join(root, "CSV", charaOneFilename), first)
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara2.csv"), second)
	_, catalog := loadCharacterTemplateCatalog(root, model.TriDisabled)
	if !catalog.Complete || len(catalog.Sources) != 2 {
		t.Fatalf("catalog = %#v", catalog)
	}
	want := map[string]string{
		filepath.Join(root, "CSV", charaOneFilename): first,
		filepath.Join(root, "CSV", "Chara2.csv"):     second,
	}
	for _, source := range catalog.Sources {
		text, ok := want[source.Identity]
		digest := sha256.Sum256([]byte(text))
		if !ok || source.Source != text || source.SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatalf("catalog source = %#v", source)
		}
		delete(want, source.Identity)
	}
	if len(want) != 0 {
		t.Fatalf("missing catalog sources: %#v", want)
	}
}

func TestCharacterTemplateFactsRespectSearchState(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara0.csv"), "NO,0\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "nested", charaOneFilename), "NO,1\n")
	for _, test := range []struct {
		name     string
		search   model.TriState
		definite bool
		possible bool
	}{
		{"disabled", model.TriDisabled, false, false},
		{"enabled", model.TriEnabled, true, true},
		{"unknown", model.TriUnknown, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := loadCharacterTemplateFacts(root, test.search)
			if facts.DefiniteAll.Contains(1) != test.definite || facts.PossibleAll.Contains(1) != test.possible {
				t.Fatalf(templateFactsFormat, facts)
			}
		})
	}
}

func TestCharacterTemplateFactsTreatAmbiguousSPAsPossibleBoth(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara9.csv"), "NO,9\nCFLAG,0,not-a-number\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if !facts.PossibleNormal.Contains(9) || !facts.PossibleSP.Contains(9) || facts.DefiniteNormal.Contains(9) || facts.DefiniteSP.Contains(9) {
		t.Fatalf(templateFactsFormat, facts)
	}
}

func TestCharacterTemplateFactsResolveCFLAGAlias(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-1824", false, false)
	facts, _ := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if !facts.DefiniteSP.Contains(1) || facts.DefiniteNormal.Contains(1) {
		t.Fatalf("facts=%#v", facts)
	}
}

func TestCharacterTemplateFactsUseFinalCFLAGIndexNames(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,ALPHA\n0,BETA\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,ALPHA,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-1824", false, false)
	if _, found := aliases["CFLAG"]["ALPHA"]; found {
		t.Fatalf("overwritten alias remained active: %#v", aliases["CFLAG"])
	}
	facts, _ := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if facts.DefiniteSP.Contains(1) {
		t.Fatalf("overwritten alias classified character as SP: %#v", facts)
	}
}

func TestCharacterTemplateFactsUseLowestFinalCFLAGIndexForDuplicateNames(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "1,ALPHA\n0,ALPHA\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,ALPHA,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-1824", false, false)
	if aliases["CFLAG"]["ALPHA"] != 0 {
		t.Fatalf("duplicate alias did not use lowest final index: %#v", aliases["CFLAG"])
	}
	facts, _ := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if !facts.DefiniteSP.Contains(1) {
		t.Fatalf("duplicate alias failed to classify SP: %#v", facts)
	}
}

func TestCharacterTemplateFactsMatchRuntimeCFLAGWhitespace(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG, 0,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-1824", false, false)
	facts, _ := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if facts.DefiniteSP.Contains(1) || !facts.DefiniteNormal.Contains(1) {
		t.Fatalf("leading selector space was treated as SP: %#v", facts)
	}
	valueRoot := t.TempDir()
	writeFrontendFile(t, filepath.Join(valueRoot, "CSV", "CFLAG.csv"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(valueRoot, "CSV", "Chara1.csv"), "NO,1\nCFLAG,0, 0\n")
	_, aliases, _, reader = loadCSVFactsWithRenameReader(valueRoot, "emuera-1824", false, false)
	facts, _ = loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(valueRoot, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if !facts.DefiniteSP.Contains(1) {
		t.Fatalf("leading value space did not preserve runtime default: %#v", facts)
	}
}

func TestCharacterTemplateFactsRejectCFLAGAliasCaseCollision(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "cflag.CSV"), "0,OTHER\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-1824", false, false)
	facts, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-1824")
	if facts.DefiniteSP.Contains(1) || len(catalog.CFLAGAliases) != 0 {
		t.Fatalf("facts=%#v catalog=%#v aliases=%#v", facts, catalog, aliases)
	}
}

func TestCharacterTemplateCatalogRejectsOrphanCFLAGAlias(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.als"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-em", false, false)
	_, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-em")
	if len(catalog.CFLAGAliases) != 0 {
		t.Fatalf("orphan aliases=%#v", catalog.CFLAGAliases)
	}
}

func TestCharacterTemplateCatalogIncludesModernCFLAGAliasWithBase(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,BASE\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.als"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-em", false, false)
	facts, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-em")
	if !facts.DefiniteSP.Contains(1) || len(catalog.CFLAGAliases) != 2 {
		t.Fatalf("facts=%#v aliases=%#v", facts, catalog.CFLAGAliases)
	}
}

func TestCharacterTemplateCatalogRejectsCFLAGAliasCaseCollision(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,BASE\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.als"), "0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "cflag.ALS"), "0,OTHER\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-em", false, false)
	_, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-em")
	if !catalog.CFLAGAliasesKnown || catalog.CFLAGAliasesComplete {
		t.Fatalf("alias collision was treated as complete: %#v", catalog)
	}
}

func TestCharacterTemplateCatalogRejectsMalformedModernCFLAGAlias(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), "0,BASE\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "CFLAG.als"), "{\n0,SPECIAL\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\nCFLAG,SPECIAL,1\n")
	_, aliases, _, reader := loadCSVFactsWithRenameReader(root, "emuera-em", false, false)
	_, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, nil, model.TriEnabled, model.TriEnabled, aliases, "emuera-em")
	if !catalog.CFLAGAliasesKnown || catalog.CFLAGAliasesComplete {
		t.Fatalf("malformed alias was treated as complete: %#v", catalog)
	}
}

func TestCharacterTemplateParserUnknownCFLAGAliasStaysUnknown(t *testing.T) {
	records, runtime, ok := parseCharacterTemplatesWithPolicies("NO,1\nCFLAG,SPECIAL,1\n", characterTemplateCaseInsensitive, characterTemplateFullSpaceEnabled)
	if !ok || runtime.kind != characterTemplateUnknown || len(records) != 1 || records[0].kind != characterTemplateUnknown {
		t.Fatalf("records=%#v runtime=%#v ok=%v", records, runtime, ok)
	}
}

func TestCharacterTemplateFactsApplyLaterRowsToFirstTemplate(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara9.csv"), "NO,9\nCFLAG,0,unknown\nENDCHR,9\nNO,9\nCFLAG,0,0\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if !facts.DefiniteNormal.Contains(9) || facts.DefiniteSP.Contains(9) {
		t.Fatalf("duplicate NO did not update first template: %#v", facts)
	}
}

func TestCharacterTemplateFactsTreatCaseCollidingCSVDirsAsAmbiguous(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", charaOneFilename), "NO,1\n")
	writeFrontendFile(t, filepath.Join(root, "csv", "Chara2.csv"), "NO,2\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if facts.Complete || len(facts.DefiniteAll) != 0 || !facts.PossibleAll.Contains(1) || !facts.PossibleAll.Contains(2) {
		t.Fatalf("case-colliding CSV directories were treated as definite: %#v", facts)
	}
}

func TestCharacterTemplateFactsTreatCaseCollidingCSVFilesAsAmbiguous(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\n")
	writeFrontendFile(t, filepath.Join(root, "CSV", "chara1.CSV"), "NO,2\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if facts.Complete || len(facts.DefiniteAll) != 0 || !facts.PossibleAll.Contains(1) || !facts.PossibleAll.Contains(2) {
		t.Fatalf("case-colliding CSV files were treated as definite: %#v", facts)
	}
}

func TestCharacterTemplateFactsAreIncompleteAfterUndecodableCandidate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "CSV", "CharaBad.csv")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte{0xff, 0xfe, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if loadCharacterTemplateFacts(root, model.TriDisabled).Complete {
		t.Fatal("incomplete catalog marked complete")
	}
}

func TestAnalyzeReportsCharacterTemplateDecodeFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "CSV", "CharaBad.csv")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte{0xff, 0xfe, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA001" && filepath.Base(candidate.At.File) == "CharaBad.csv" {
			return
		}
	}
	t.Fatalf("missing character template decode diagnostic: %#v", result.Candidates)
}

func TestAnalyzeReportsCharacterTemplateReadFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(root, "CSV", "CharaBad.csv")); err != nil {
		t.Fatal(err)
	}
	if facts := loadCharacterTemplateFacts(root, model.TriDisabled); facts.Complete {
		t.Fatal("unreadable character file produced a complete catalog")
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" && filepath.Base(candidate.At.File) == "CharaBad.csv" {
			return
		}
	}
	t.Fatalf("missing character template ERA000: %#v", result.Candidates)
}

func TestCharacterTemplateFilesIgnoreDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(root, "CSV", "Chara.csv")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(root, "CSV", "unrelated.txt")); err != nil {
		t.Fatal(err)
	}
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara1.csv"), "NO,1\n")
	facts := loadCharacterTemplateFacts(root, model.TriDisabled)
	if !facts.Complete || !facts.DefiniteAll.Contains(1) || !facts.PossibleAll.Contains(1) {
		t.Fatalf(templateFactsFormat, facts)
	}
	writeFrontendFile(t, filepath.Join(root, "main.erb"), "@MAIN\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Project.LoaderFacts().CharacterCatalog.Complete {
		t.Fatalf("character catalog incomplete: %#v", result.Project.LoaderFacts().CharacterCatalog)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" {
			t.Fatalf("directory symlink produced ERA000: %#v", result.Candidates)
		}
	}
}

func TestCharacterTemplateFactsKeepMissingCSVIncomplete(t *testing.T) {
	facts := loadCharacterTemplateFacts(t.TempDir(), model.TriUnknown)
	if facts.Complete || len(facts.PossibleAll) != 0 || len(facts.DefiniteAll) != 0 {
		t.Fatalf(templateFactsFormat, facts)
	}
}

func TestCharacterTemplateFactsTreatExistingEmptyCSVAsComplete(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	facts := loadCharacterTemplateFacts(root, model.TriUnknown)
	if !facts.Complete || len(facts.PossibleAll) != 0 || len(facts.DefiniteAll) != 0 {
		t.Fatalf(templateFactsFormat, facts)
	}
}

func writeFrontendFile(t *testing.T, path, source string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCharacterTemplateNumericCFLAGSelectors(t *testing.T) {
	for _, test := range []struct {
		selector string
		kind     characterTemplateKind
	}{
		{"0", characterTemplateSP}, {"0x0", characterTemplateSP}, {"0b0", characterTemplateSP},
		{"0junk", characterTemplateSP}, {"0x1", characterTemplateNormal}, {"0b1", characterTemplateNormal},
		{"0e1", characterTemplateUnknown}, {"0b02", characterTemplateUnknown}, {"0b1e-1", characterTemplateUnknown}, {"0xff", characterTemplateNormal}, {"0x0p1", characterTemplateUnknown}, {"0x_1", characterTemplateUnknown}, {"0\xff", characterTemplateUnknown},
		{"-0x8000000000000000", characterTemplateUnknown},
	} {
		t.Run(test.selector, func(t *testing.T) {
			record := characterTemplateRecord{kind: characterTemplateNormal}
			applyCharacterFlag(&record, "CFLAG", []string{"CFLAG", test.selector, "1"}, nil, true)
			if record.kind != test.kind {
				t.Fatalf("kind=%v want=%v", record.kind, test.kind)
			}
		})
	}
}

func TestAmbiguousCharacterDecodingsKeepCatalogFacts(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara.csv"), "NO,1\n; \xb0\xa1\n")
	facts, catalog := loadCharacterTemplateCatalog(root, model.TriDisabled, "emuera-em")
	if !facts.Complete || !facts.DefiniteAll.Contains(1) || !facts.PossibleAll.Contains(1) || facts.PossibleAll.Contains(2) {
		t.Fatalf("facts=%+v", facts)
	}
	if catalog.Complete || len(catalog.Sources) != 0 {
		t.Fatalf("ambiguous source must not be authenticated as one decoding: %+v", catalog)
	}
}

func TestAmbiguousCharacterDecodingsKeepPossibleID(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "Chara.csv"), "　NO,2\n")
	facts, _ := loadCharacterTemplateCatalog(root, model.TriDisabled, "emuera-em")
	if !facts.Complete || facts.DefiniteAll.Contains(2) || !facts.PossibleAll.Contains(2) {
		t.Fatalf("facts=%+v", facts)
	}
}

func TestCharacterTemplatesKeepPossibleIDWhenCasePolicyUnknown(t *testing.T) {
	records, _, definite := parseCharacterTemplatesWithAliasesAndPolicies("no,2\n", characterTemplateCaseUnknown, characterTemplateFullSpaceEnabled, " ", model.TriEnabled, runtimelex.MarkersModern, false, nil, false)
	if definite || len(records) != 1 || records[0].id != 2 {
		t.Fatalf("records=%v definite=%v", records, definite)
	}
}
