package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/prepaser/eracheck/internal/auditevidence"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/model"
)

func TestVerifyGeneratedOutcomesPreservesExplicitEngine(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\n#DIM X\n;\xc3\xa9\nX = 0\nIF X == 0\nPRINTL example\nENDIF\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, audits, err := analyzer.AnalyzeWithOptionsAudits(root, analyzer.Options{Engine: "emuera-1824", Proofs: true, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if len(audits.ProofOutcomes) == 0 {
		t.Fatal("no proof outcomes generated")
	}
	path := filepath.Join(root, "outcomes.jsonl")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range audits.ProofOutcomes {
		if outcome.Engine != "emuera-1824" {
			t.Fatalf("outcome engine = %q", outcome.Engine)
		}
		if err := json.NewEncoder(file).Encode(outcome); err != nil {
			file.Close()
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, root); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyOutcomeFileRejectsChangedDependencies(t *testing.T) {
	for _, change := range []string{"declaration", "configuration"} {
		t.Run(change, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "project")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			source := "@MAIN\nSKIPDISP 0\nUSER_Z=1\n[IF_FEATURE]\nUSER_Z=0\n[ENDIF]\nPRINTV 1/USER_Z\nRETURN\n"
			for name, contents := range map[string]string{
				"main.erb":    source,
				"vars.erh":    "#DIM USER_Z\n",
				".eracheckrc": "engine=emuera-em\nworld=closed\ndefine=FEATURE\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			records := filepath.Join(parent, "outcomes.jsonl")
			var stdout, stderr bytes.Buffer
			status := run([]string{"-evidence", filepath.Join(parent, "evidence.jsonl"), "-proof-outcome-evidence", records, root}, &stdout, &stderr)
			if status != 0 {
				t.Fatalf("audit status=%d: %s", status, stderr.String())
			}
			if err := verifyOutcomeFile(records, root); err != nil {
				t.Fatalf("unchanged outcome rejected: %v", err)
			}
			name, contents := "vars.erh", "#DIMS USER_Z\n"
			if change == "configuration" {
				name, contents = ".eracheckrc", "engine=emuera-em\nworld=closed\n"
			}
			if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := verifyOutcomeFile(records, root); err == nil {
				t.Fatal("stale outcome accepted after changing " + change)
			}
		})
	}
}

func TestVerifyOutcomeFileReplaysAPIOptions(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, ".eracheckrc")
	if err := os.WriteFile(configPath, []byte("engine=emuera-em\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\n#DIM USER_N\nSKIPDISP 0\n[IF_FEATURE]\nUSER_N=0\n[ELSE]\nUSER_N=1\n[ENDIF]\nPRINTV 1/USER_N\nPRINTV 1/(USER_N-1)\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	var outcomes []analyzer.ProofOutcomeAuditRecord
	for _, defines := range []map[string]bool{{"feature": true}, {}} {
		_, audit, err := analyzer.AnalyzeWithOptionsSelectedAudits(root, analyzer.Options{
			AnalysisLevel: "medium", World: "closed", Defines: defines,
		}, analyzer.AuditSelection{ProofOutcomes: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(audit.ProofOutcomes) == 0 || audit.ProofOutcomes[0].Replay == nil {
			t.Fatalf("missing outcome replay context: %+v", audit.ProofOutcomes)
		}
		outcomes = append(outcomes, audit.ProofOutcomes...)
	}
	path := filepath.Join(t.TempDir(), "outcomes.jsonl")
	if err := writeJSONLines(path, outcomes); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("engine=emuera-em\ndefine=OTHER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, root); err == nil {
		t.Fatal("replay accepted a changed analysis configuration")
	}
}

func TestSummaryOnlyMatchesDetailedAndSourceVerifiedAudit(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "main.erb"), []byte("@MAIN\n#DIM X\nX=0\nIF X==0\nPRINTL example\nENDIF\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var expectedStdout, expectedEvidence, expectedSummary []byte
	for _, mode := range []string{"summary", "detailed", "verified"} {
		evidence := filepath.Join(root, mode+"-evidence.jsonl")
		summary := filepath.Join(root, mode+"-summary.jsonl")
		args := []string{"-evidence", evidence, "-proof-outcome-summary", summary}
		if mode != "summary" {
			args = append(args, "-verify-source")
		}
		if mode == "detailed" {
			args = append(args, "-proof-outcome-evidence", filepath.Join(root, "outcomes.jsonl"))
		}
		args = append(args, project)
		var stdout, stderr bytes.Buffer
		if status := run(args, &stdout, &stderr); status != 0 {
			t.Fatalf("%s status=%d stderr=%s", mode, status, stderr.String())
		}
		gotEvidence, err := os.ReadFile(evidence)
		if err != nil {
			t.Fatal(err)
		}
		gotSummary, err := os.ReadFile(summary)
		if err != nil {
			t.Fatal(err)
		}
		if mode == "summary" {
			expectedStdout, expectedEvidence, expectedSummary = bytes.Clone(stdout.Bytes()), gotEvidence, gotSummary
			continue
		}
		if !bytes.Equal(stdout.Bytes(), expectedStdout) || !bytes.Equal(gotEvidence, expectedEvidence) || !bytes.Equal(gotSummary, expectedSummary) {
			t.Fatalf("%s audit differs from summary-only output", mode)
		}
	}
	outcomes, err := os.ReadFile(filepath.Join(root, "outcomes.jsonl"))
	if err != nil || len(outcomes) == 0 {
		t.Fatalf("detailed outcomes missing: %s, %v", outcomes, err)
	}
}

func TestVerifyOutcomeFileAcceptsEmptyInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyOutcomeFileRejectsMalformedJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(path, []byte("{not-json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, t.TempDir()); err == nil {
		t.Fatal("malformed outcome accepted")
	}
}

func TestVerifyOutcomeFileRejectsMissingSource(t *testing.T) {
	root := t.TempDir()
	file := "missing.erb"
	identity, err := model.AuditIdentity(root, model.AuditIdentityFields{File: file, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "outcomes.jsonl")
	data := `{"identity":"` + identity + `","file":"` + file + `","line":1,"column":1,"kind":"condition","code":"ERA200","expression":"X","sourceSHA256":"0000000000000000000000000000000000000000000000000000000000000000"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, root); err == nil {
		t.Fatal("missing source accepted")
	}
}

func TestVerifyOutcomeFileAcceptsSingleFileTarget(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "main.erb")
	source := []byte("@MAIN\n#DIM X\nX=0\nIF X==0\nPRINTL example\nENDIF\nRETURN\n")
	if err := os.WriteFile(file, source, 0o600); err != nil {
		t.Fatal(err)
	}
	_, audit, err := analyzer.AnalyzeWithOptionsAudits(file, analyzer.Options{Proofs: true, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "outcomes.jsonl")
	if len(audit.ProofOutcomes) == 0 {
		t.Fatal("no proof outcomes generated")
	}
	if err := writeJSONLines(path, audit.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, file); err != nil {
		t.Fatal(err)
	}
	audit.ProofOutcomes[0].Status = ""
	if err := writeJSONLines(path, audit.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, file); err == nil {
		t.Fatal("outcome without status accepted")
	}
}

func TestVerifyOutcomeFileNormalizesSymlinkRoot(t *testing.T) {
	parent := t.TempDir()
	physical := filepath.Join(parent, "physical")
	if err := os.Mkdir(physical, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(physical, "main.erb")
	source := []byte("@MAIN\n#DIM X\nX=0\nIF X==0\nPRINTL example\nENDIF\nRETURN\n")
	if err := os.WriteFile(file, source, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(physical, link); err != nil {
		t.Fatal(err)
	}
	_, audit, err := analyzer.AnalyzeWithOptionsAudits(physical, analyzer.Options{Proofs: true, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "outcomes.jsonl")
	if len(audit.ProofOutcomes) == 0 {
		t.Fatal("no proof outcomes generated")
	}
	if err := writeJSONLines(path, audit.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{link, link + string(filepath.Separator)} {
		if err := verifyOutcomeFile(path, root); err != nil {
			t.Fatalf("root %q: %v", root, err)
		}
	}
}

func TestValidateAuditPathsRejectsOutputTargetAlias(t *testing.T) {
	target := filepath.Join(t.TempDir(), "main.erb")
	want := []byte("source")
	if err := os.WriteFile(target, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateAuditPaths(target, target); err == nil {
		t.Fatal("target output alias accepted")
	}
	if _, _, err := validateAuditPaths(target, filepath.Dir(target)); err == nil {
		t.Fatal("output directory accepted")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("target changed after validation: %q", got)
	}
}

func TestValidateAuditPathsRejectsOutputCollisions(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "main.erb")
	output := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(target, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []byte("old")
	if err := os.WriteFile(output, want, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, ".", "audit.jsonl")
	if _, _, err := validateAuditPaths(target, output, alias); err == nil {
		t.Fatal("colliding outputs accepted")
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("output changed after validation: %q", got)
	}
}

func TestValidateAuditPathsRejectsHardlinkAlias(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "main.erb")
	alias := filepath.Join(dir, "alias.jsonl")
	if err := os.WriteFile(target, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, alias); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateAuditPaths(target, alias); err == nil {
		t.Fatal("hardlink target alias accepted")
	}
}

func TestValidateAuditPathsRejectsOutputConfigInTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "project")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(target, "emuera.config")
	if err := os.WriteFile(config, []byte("Engine:common\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateAuditPaths(target, config); err == nil {
		t.Fatal("config output accepted")
	}
}

func TestAuditFileTargetProtectsProjectConfig(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source.erb")
	if err := os.WriteFile(source, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	target := filepath.Join(project, "main.erb")
	if err := os.Symlink(source, target); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(parent, "options")
	want := []byte("engine=emuera-em\n")
	if err := os.WriteFile(config, want, 0o600); err != nil {
		t.Fatal(err)
	}
	configLink := filepath.Join(project, ".eracheckrc")
	if err := os.Symlink(config, configLink); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	for _, output := range []string{configLink, config} {
		stderr.Reset()
		if status := run([]string{"-evidence", output, target}, &stdout, &stderr); status != 2 || !strings.Contains(stderr.String(), "aliases project config") {
			t.Fatalf("output %q: status %d, stderr %q", output, status, stderr.String())
		}
	}
	got, err := os.ReadFile(config)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("project config = %q, err %v", got, err)
	}
	stderr.Reset()
	output := filepath.Join(project, "audit.jsonl")
	if status := run([]string{"-evidence", output, target}, &stdout, &stderr); status != 0 {
		t.Fatalf("sibling output: status %d, stderr %q", status, stderr.String())
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAuditPathsRejectsNewOutputInsideTarget(t *testing.T) {
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(project, alias); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{project, alias} {
		for _, output := range []string{filepath.Join(project, "new.jsonl"), filepath.Join(alias, "nested", "new.jsonl")} {
			if _, _, err := validateAuditPaths(target, output); err == nil {
				t.Fatalf("accepted output %s inside %s", output, target)
			}
		}
		if _, _, err := validateAuditPaths(target, filepath.Join(parent, "outside.jsonl")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditTargetPreservesSymlinkConfiguration(t *testing.T) {
	parent := t.TempDir()
	physical, alias := filepath.Join(parent, "physical"), filepath.Join(parent, "alias")
	for _, dir := range []string{physical, alias} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(physical, "main.erb")
	source := []byte("@MAIN\n#DIM X\n;\xc3\xa9\nX = 0\nIF X == 0\nPRINTL example\nENDIF\nRETURN\n")
	if err := os.WriteFile(file, source, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(alias, ".eracheckrc"), []byte("engine=emuera-1824\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(alias, "main.erb")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	target, _, err := validateAuditPaths(link, filepath.Join(parent, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := analyzer.AnalyzeWithOptions(link, analyzer.Options{Proofs: true, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	got, audits, err := analyzer.AnalyzeWithOptionsAudits(target, analyzer.Options{Proofs: true, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if len(want.Diagnostics) == 0 || !reflect.DeepEqual(got.Diagnostics, want.Diagnostics) {
		t.Fatalf("audit diagnostics = %+v, normal = %+v", got.Diagnostics, want.Diagnostics)
	}
	if len(audits.ProofOutcomes) == 0 {
		t.Fatal("no proof outcomes generated")
	}
	path := filepath.Join(parent, "outcomes.jsonl")
	for i := range audits.ProofOutcomes {
		audits.ProofOutcomes[i].Engine = ""
	}
	if err := writeJSONLines(path, audits.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	verifyTarget, err := validatedTargetPath(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, verifyTarget); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAuditPathsRejectsDisguisedSymlinkOutput(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "project")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(target, "emuera.config")
	if err := os.WriteFile(config, []byte("Engine:common\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(target, "report.csv")
	if err := os.Symlink(filepath.Base(config), output); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateAuditPaths(target, output); err == nil {
		t.Fatal("symlink output accepted")
	}
}

func TestWriteJSONLinesReplacesOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONLines(path, []string{"new"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "\"new\"\n" {
		t.Fatalf("unexpected output: %q", got)
	}
}

func TestWriteJSONLinesPreservesOutputPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONLines(path, []string{"new"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Fatalf("output mode = %o, want 640", got)
	}
}

type failingJSONRecord struct{}

func (failingJSONRecord) MarshalJSON() ([]byte, error) {
	return nil, errors.New("encode failed")
}

func TestWriteJSONLinesKeepsPriorOutputOnEncodeFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	want := []byte("old\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONLines(path, []any{"first", failingJSONRecord{}}); err == nil {
		t.Fatal("encoding failure accepted")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("prior output changed after encode failure: %q", got)
	}
}

func TestAuditRejectsOutputsThatAliasLoadedInputs(t *testing.T) {
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	external := filepath.Join(parent, "external")
	if err := os.MkdirAll(filepath.Join(project, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(external, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(external, "main.erb")
	contents := []byte("@MAIN\n#DIM USER_X\nUSER_X=0\nIF USER_X==0\nPRINTL test\nENDIF\nRETURN\n")
	if err := os.WriteFile(source, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(project, "ERB")); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(project, "emuera.config")
	sizes := filepath.Join(project, "CSV", "VariableSize.csv")
	for path, data := range map[string][]byte{
		config: []byte("SearchSubdirectory:YES\n"),
		sizes:  []byte("CFLAG,2000\n"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(parent, "hardlink.csv")
	if err := os.Link(sizes, alias); err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{source, config, sizes, alias} {
		t.Run(filepath.Base(input), func(t *testing.T) {
			before, err := os.ReadFile(input)
			if err != nil {
				t.Fatal(err)
			}
			sibling := filepath.Join(parent, "first.jsonl")
			if err := os.WriteFile(sibling, []byte("previous\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			target := project
			if input == config || input == sizes || input == alias {
				target = filepath.Join(project, "file.erb")
				if err := os.WriteFile(target, contents, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			if status := run([]string{"-evidence", sibling, "-selector-evidence", input, target}, &stdout, &stderr); status != 2 {
				t.Fatalf("input %s: status %d, stderr %q", input, status, stderr.String())
			}
			after, err := os.ReadFile(input)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("input changed: %q, err=%v", after, err)
			}
			got, err := os.ReadFile(sibling)
			if err != nil || string(got) != "previous\n" {
				t.Fatalf("earlier output changed: %q, err=%v", got, err)
			}
		})
	}
}

func TestAuditRejectsCaseVariantOfExistingInput(t *testing.T) {
	root := t.TempDir()
	csv := filepath.Join(root, "CSV")
	if err := os.Mkdir(csv, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "main.erb")
	if err := os.WriteFile(file, []byte("@MAIN\nRETURN\n@F(ARG=ITEMPRICE:\"MISSING\")\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(csv, "Item.csv"), []byte("0,KEY,10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(csv, "iTeM.CsV")
	var stdout, stderr bytes.Buffer
	if status := run([]string{"-evidence", output, file}, &stdout, &stderr); status != 2 {
		t.Fatalf("case variant status %d, stderr %q", status, stderr.String())
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("case variant output exists or cannot be inspected: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if status := run([]string{"-evidence", filepath.Join(csv, "audit.jsonl"), file}, &stdout, &stderr); status != 0 {
		t.Fatalf("independent output status %d, stderr %q", status, stderr.String())
	}
}

func TestAuditVerifiesDiscoveredSourceThroughExternalDirectory(t *testing.T) {
	parent := t.TempDir()
	project, external := filepath.Join(parent, "project"), filepath.Join(parent, "external")
	for _, dir := range []string{project, external} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	source := []byte("@MAIN\n#DIM USER_X\nUSER_X=0\nIF USER_X==0\nPRINTL test\nENDIF\nRETURN\n")
	if err := os.WriteFile(filepath.Join(external, "main.erb"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(project, "ERB")); err != nil {
		t.Fatal(err)
	}
	evidence, outcomes := filepath.Join(parent, "audit.jsonl"), filepath.Join(parent, "outcomes.jsonl")
	var stdout, stderr bytes.Buffer
	status := run([]string{"-verify-source", "-evidence", evidence, "-proof-outcome-evidence", outcomes, project}, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("audit status %d, stderr %q", status, stderr.String())
	}
	data, err := os.ReadFile(outcomes)
	if err != nil || len(data) == 0 {
		t.Fatalf("proof outcomes %q, err=%v", data, err)
	}
	stdout.Reset()
	stderr.Reset()
	if status := run([]string{"-verify-outcomes", outcomes, project}, &stdout, &stderr); status != 0 {
		t.Fatalf("verification status %d, stderr %q", status, stderr.String())
	}
}

func TestAuditRejectsNewRuntimeInputPath(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "csv"), 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "main.erb")
	if err := os.WriteFile(source, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"EMUERA.CONFIG", "csv/variablesize.CSV", "csv/_FIXED.CONFIG"} {
		var stdout, stderr bytes.Buffer
		path := filepath.Join(root, filepath.FromSlash(name))
		if status := run([]string{"-evidence", path, source}, &stdout, &stderr); status != 2 {
			t.Fatalf("input %s: status %d, stderr %q", name, status, stderr.String())
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("input %s created, stat error %v", name, err)
		}
	}
}

func TestAuditCLIReplaysExplicitEncodingAndWorld(t *testing.T) {
	for _, single := range []bool{false, true} {
		t.Run(fmt.Sprintf("file-%t", single), func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "main.erb")
			data := []byte("@MAIN\n;\x81\x41\n#DIM USER_X\nSKIPDISP 0\nUSER_X=0\nPRINTV 1/USER_X\nRETURN\n")
			if err := os.WriteFile(source, data, 0o600); err != nil {
				t.Fatal(err)
			}
			target, world := root, "closed"
			if single {
				target, world = source, "open"
			}
			destination := t.TempDir()
			proof := filepath.Join(destination, "outcomes.jsonl")
			var stdout, stderr bytes.Buffer
			status := run([]string{"-evidence", filepath.Join(destination, "evidence.jsonl"), "-proof-outcome-evidence", proof, "-verify-source", "-engine", "emuera-em", "-world", world, "-encoding", "cp949", target}, &stdout, &stderr)
			if status != 0 {
				t.Fatalf("audit failed (%d): %s", status, stderr.String())
			}
			file, err := os.Open(proof)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = file.Close() })
			var outcome auditevidence.OutcomeRecord
			if err := json.NewDecoder(file).Decode(&outcome); err != nil {
				t.Fatal(err)
			}
			if outcome.Replay == nil || outcome.Replay.Encoding != "cp949" || outcome.Replay.World != world {
				t.Fatalf("unexpected replay context: %+v", outcome.Replay)
			}
			if err := verifyOutcomeFile(proof, target); err != nil {
				t.Fatal(err)
			}
			stdout.Reset()
			stderr.Reset()
			if status := run([]string{"-verify-outcomes", proof, "-encoding", "cp932", target}, &stdout, &stderr); status == 0 {
				t.Fatal("verification accepted an overriding encoding")
			}
		})
	}
}
