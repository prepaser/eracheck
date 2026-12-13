package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterDiscoveryUsesNativePreloadCaseEquivalence(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"CHARAΣ.CSV", "CHARAς.CSV", "CHARA1.CſV", "CHARA2.CSV"} {
		writeFrontendFile(t, filepath.Join(root, name), "NO,1\n")
	}
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, recursive := range []bool{false, true} {
			paths, complete := characterTemplateFilesWithReader(root, recursive, newCSVSourceReader(engine), nil)
			wantCount := 4
			if engine == "emuera-em" {
				wantCount = 3
			}
			if complete != (engine == "emuera-1824") || len(paths) != wantCount {
				t.Fatalf("engine=%s recursive=%t complete=%t paths=%#v", engine, recursive, complete, paths)
			}
			for _, path := range paths {
				name := filepath.Base(path.path)
				wantConditional := engine != "emuera-1824" && (name == "CHARAΣ.CSV" || name == "CHARAς.CSV") || engine == "common" && name == "CHARA1.CſV"
				if path.conditional != wantConditional {
					t.Fatalf("engine=%s recursive=%t path=%#v", engine, recursive, path)
				}
			}
		}
	}
}

func TestCharacterCatalogDoesNotPublishAmbiguousPreloadFacts(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"CHARAΣ.CSV": "NO,1\n", "CHARAς.CSV": "NO,2\n", "CHARA3.CſV": "NO,3\n", "CHARA4.CSV": "NO,4\n",
	} {
		writeFrontendFile(t, filepath.Join(root, "CSV", name), source)
	}
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			facts, _ := loadCharacterTemplateCatalog(root, model.TriDisabled, engine)
			for id := int64(1); id <= 4; id++ {
				wantDefinite := engine == "emuera-1824" || id == 4
				wantPossible := engine != "emuera-em" || id != 3
				if facts.DefiniteAll.Contains(id) != wantDefinite || facts.PossibleAll.Contains(id) != wantPossible {
					t.Fatalf("id=%d facts=%#v", id, facts)
				}
			}
		})
	}
}

func TestRecursiveCharacterDiscoveryReportsFailedCandidate(t *testing.T) {
	root := t.TempDir()
	csv := filepath.Join(root, "CSV")
	missing := filepath.Join(csv, "nested", "Chara1.csv")
	valid := filepath.Join(csv, "nested", "Chara2.csv")
	writeFrontendFile(t, valid, "NO,2\n")
	if err := os.Symlink("missing", missing); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink("missing", filepath.Join(csv, "nested", "unrelated.txt")); err != nil {
		t.Fatal(err)
	}
	reader := newCSVSourceReader("emuera-em")
	var issues []model.DiagnosticCandidate
	add := func(path string, line int, code, message string) {
		issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line}, Code: code, Message: message})
	}
	paths, complete := characterTemplateFilesWithReader(csv, true, reader, add)
	if complete || len(paths) != 1 || paths[0].path != valid {
		t.Fatalf("paths=%#v complete=%t", paths, complete)
	}
	if len(issues) != 1 || issues[0].Code != "ERA000" || issues[0].At.File != missing {
		t.Fatalf("issues=%#v", issues)
	}
	reader.reportPendingReadErrors(add)
	if len(issues) != 1 {
		t.Fatalf("duplicate issues=%#v", issues)
	}
	_, complete = characterTemplateFilesWithReader(csv, false, reader, add)
	if !complete || len(issues) != 1 {
		t.Fatalf("nonrecursive complete=%t issues=%#v", complete, issues)
	}
	unknownReader := newCSVSourceReader("common")
	unknownIssues := 0
	unknownAdd := func(string, int, string, string) {
		unknownIssues++
	}
	unknownPaths, complete := characterTemplatePathsInDirWithReader(csv, model.TriUnknown, false, unknownReader, unknownAdd)
	unknownReader.reportPendingReadErrors(unknownAdd)
	if complete || unknownIssues != 0 || len(unknownPaths) != 1 || !unknownPaths[0].conditional {
		t.Fatalf("unknown paths=%#v complete=%t issues=%d", unknownPaths, complete, unknownIssues)
	}

	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Search subfolders:YES\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@MAIN\nRETURN\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts()
	if facts.CharacterTemplates.Complete || facts.CharacterCatalog.Complete || !facts.CharacterTemplates.DefiniteAll.Contains(2) {
		t.Fatalf("facts=%#v catalog=%#v", facts.CharacterTemplates, facts.CharacterCatalog)
	}
	count := 0
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" && issue.At.File == missing {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("candidate count=%d, all=%#v", count, result.Candidates)
	}
}

func TestRecursiveCharacterDiscoveryReportsUnreadableDirectory(t *testing.T) {
	root := t.TempDir()
	csv := filepath.Join(root, "CSV")
	dir := filepath.Join(csv, "nested")
	writeFrontendFile(t, filepath.Join(dir, "Chara1.csv"), "NO,1\n")
	if err := os.Chmod(dir, 0); err != nil {
		t.Skipf("cannot change directory permissions: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("directory permissions do not restrict this user")
	}
	reader := newCSVSourceReader("emuera-em")
	var issues []model.DiagnosticCandidate
	add := func(path string, line int, code, message string) {
		issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line}, Code: code, Message: message})
	}
	_, complete := characterTemplateFilesWithReader(csv, true, reader, add)
	if complete || len(issues) != 1 || issues[0].Code != "ERA000" || issues[0].At.File != dir {
		t.Fatalf("complete=%t issues=%#v", complete, issues)
	}
	reader.reportPendingReadErrors(add)
	if len(issues) != 1 {
		t.Fatalf("duplicate issues=%#v", issues)
	}
	_, complete = characterTemplateFilesWithReader(csv, false, reader, add)
	if !complete || len(issues) != 1 {
		t.Fatalf("nonrecursive complete=%t issues=%#v", complete, issues)
	}
	unknownReader := newCSVSourceReader("common")
	unknownIssues := 0
	unknownAdd := func(string, int, string, string) { unknownIssues++ }
	_, complete = characterTemplatePathsInDirWithReader(csv, model.TriUnknown, false, unknownReader, unknownAdd)
	unknownReader.reportPendingReadErrors(unknownAdd)
	if complete || unknownIssues != 0 {
		t.Fatalf("unknown complete=%t issues=%d", complete, unknownIssues)
	}
}

func TestConditionalCharacterCandidateErrorsStayConditional(t *testing.T) {
	for _, kind := range []string{"unreadable", "decode", "logical"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			bad := filepath.Join(root, "CSV", "nested", "Chara1.csv")
			valid := filepath.Join(root, "CSV", "nested", "Chara2.csv")
			writeFrontendFile(t, bad, "NO,1\n")
			writeFrontendFile(t, valid, "NO,2\n")
			switch kind {
			case "unreadable":
				if err := os.Chmod(bad, 0); err != nil {
					t.Skipf("cannot change file permissions: %v", err)
				}
				t.Cleanup(func() { _ = os.Chmod(bad, 0o600) })
				if _, err := os.ReadFile(bad); err == nil {
					t.Skip("file permissions do not restrict this user")
				}
			case "decode":
				if err := os.WriteFile(bad, []byte{0xff, 0xfe, 0}, 0o600); err != nil {
					t.Fatal(err)
				}
			case "logical":
				writeFrontendFile(t, bad, "{\nNO,1\n")
			}
			for _, search := range []model.TriState{model.TriUnknown, model.TriEnabled} {
				reader := newCSVSourceReader("emuera-em")
				var issues []model.DiagnosticCandidate
				add := func(path string, line int, code, message string) {
					issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line}, Code: code, Message: message})
				}
				facts, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, search, reader, add, model.TriEnabled, model.TriEnabled, nil, "emuera-em")
				reader.reportPendingReadErrors(add)
				if facts.Complete || catalog.Complete || !facts.PossibleAll.Contains(2) || facts.DefiniteAll.Contains(2) != (search == model.TriEnabled) {
					t.Fatalf("search=%v facts=%#v catalog=%#v", search, facts, catalog)
				}
				if search == model.TriUnknown {
					if len(issues) != 0 || reader.readErrors[bad] != nil || reader.logicalErrors[bad] != nil {
						t.Fatalf("conditional candidate leaked errors: %#v", issues)
					}
					if _, exists := reader.sources[bad]; exists {
						t.Fatal("conditional failure entered the shared source cache")
					}
					if len(catalog.Sources) != 1 || !catalog.Sources[0].Conditional {
						t.Fatalf("conditional evidence=%#v", catalog.Sources)
					}
					continue
				}
				code := map[string]string{"unreadable": "ERA000", "decode": "ERA001", "logical": "ERA159"}[kind]
				if len(issues) != 1 || issues[0].Code != code || issues[0].At.File != bad {
					t.Fatalf("definite candidate issues=%#v", issues)
				}
			}
		})
	}
}

func TestConditionalCharacterCandidateUsesSharedSnapshot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "CSV", "nested", "Chara1.csv")
	writeFrontendFile(t, path, "NO,1\n")
	reader := newCSVSourceReader("emuera-em")
	if !reader.source(path).found {
		t.Fatal("source snapshot unavailable")
	}
	writeFrontendFile(t, path, "NO,2\n")
	facts, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriUnknown, reader, nil, model.TriEnabled, model.TriEnabled, nil, "emuera-em")
	if !catalog.Complete || !facts.PossibleAll.Contains(1) || facts.PossibleAll.Contains(2) || len(catalog.Sources) != 1 || !catalog.Sources[0].Conditional {
		t.Fatalf("facts=%#v catalog=%#v", facts, catalog)
	}
}

func TestAmbiguousCharacterDirectoryDoesNotPublishOptionalFailure(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "ambiguous"}[ambiguous], func(t *testing.T) {
			root := t.TempDir()
			bad := filepath.Join(root, "CSV", "Chara1.csv")
			if err := os.MkdirAll(filepath.Dir(bad), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("missing", bad); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			dir := "CSV"
			if ambiguous {
				dir = "csv"
			}
			writeFrontendFile(t, filepath.Join(root, dir, "Chara2.csv"), "NO,2\n")
			if ambiguous {
				upper, upperErr := os.Stat(filepath.Join(root, "CSV"))
				lower, lowerErr := os.Stat(filepath.Join(root, "csv"))
				if upperErr != nil || lowerErr != nil || os.SameFile(upper, lower) {
					t.Skip("case-distinct directories unavailable")
				}
			}
			reader := newCSVSourceReader("emuera-em")
			var issues []model.DiagnosticCandidate
			add := func(path string, line int, code, message string) {
				issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line}, Code: code, Message: message})
			}
			facts, catalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, model.TriDisabled, reader, add, model.TriEnabled, model.TriEnabled, nil, "emuera-em")
			reader.reportPendingReadErrors(add)
			if facts.Complete || catalog.Complete || !facts.PossibleAll.Contains(2) || facts.DefiniteAll.Contains(2) != !ambiguous {
				t.Fatalf("ambiguous=%t facts=%#v catalog=%#v", ambiguous, facts, catalog)
			}
			if ambiguous && len(issues) != 0 || !ambiguous && (len(issues) != 1 || issues[0].Code != "ERA000" || issues[0].At.File != bad) {
				t.Fatalf("ambiguous=%t issues=%#v", ambiguous, issues)
			}
		})
	}
}
