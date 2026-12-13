package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/pathencoding"
)

func TestAuditJSONPathsPreserveBytes(t *testing.T) {
	path := "source/\xfe%FE.erb"
	for _, record := range []any{
		analyzer.ERA200AuditRecord{File: path, Definition: path + ":1", HelperEvidence: "F@" + path + ":1#digest", Origins: []analyzer.ERA200AuditOrigin{{File: path}}},
		analyzer.SelectorAuditRecord{File: path},
		model.SuppressionAuditRecord{File: path, SourceIdentity: path},
		analyzer.LineageSuppressionAuditRecord{File: path, FailureFile: path},
		analyzer.ProofOutcomeAuditRecord{File: path, Identity: "source-bound-identity"},
	} {
		data, err := json.Marshal(jsonAuditRecord(record))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		check := func(values map[string]json.RawMessage, field, want string) {
			t.Helper()
			var encoded, format string
			if err := json.Unmarshal(values[field], &encoded); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(values[field+"Encoding"], &format); err != nil {
				t.Fatal(err)
			}
			got, err := pathencoding.Decode(encoded, format)
			if err != nil || got != want {
				t.Fatalf("%T %s: got %q, %v, want %q", record, field, got, err, want)
			}
		}
		check(fields, "file", path)
		switch record.(type) {
		case analyzer.ERA200AuditRecord:
			check(fields, "definition", path+":1")
			check(fields, "helperEvidence", "F@"+path+":1#digest")
			var origins []map[string]json.RawMessage
			if err := json.Unmarshal(fields["origins"], &origins); err != nil {
				t.Fatal(err)
			}
			check(origins[0], "file", path)
		case model.SuppressionAuditRecord:
			check(fields, "sourceIdentity", path)
		case analyzer.LineageSuppressionAuditRecord:
			check(fields, "failureFile", path)
		case analyzer.ProofOutcomeAuditRecord:
			if string(fields["identity"]) != `"source-bound-identity"` {
				t.Fatalf("identity changed: %s", data)
			}
		}
	}
}

func TestAuditResultJSONPathsPreserveBytes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames are UTF-16")
	}
	root := t.TempDir()
	names := []string{"\xfe.erb", "\ufffd.erb"}
	for i, name := range names {
		source := "@MAIN_" + string(rune('A'+i)) + "\n#DIM USER_N\nUSER_N = 0\nIF USER_N == 0\nPRINTL sample\nENDIF\nRETURN\n"
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if status := run([]string{"-evidence", filepath.Join(t.TempDir(), "evidence.jsonl"), root}, &stdout, &stderr); status != 0 {
		t.Fatalf("audit exit=%d stderr=%s", status, stderr.String())
	}
	var decoded struct {
		Diagnostics []struct {
			File         string `json:"file"`
			FileEncoding string `json:"fileEncoding"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, diagnostic := range decoded.Diagnostics {
		path, err := pathencoding.Decode(diagnostic.File, diagnostic.FileEncoding)
		if err != nil {
			t.Fatal(err)
		}
		seen[filepath.Base(path)] = true
		if filepath.Base(path) == names[0] && diagnostic.FileEncoding != "percent-byte" {
			t.Fatalf("invalid filename encoding = %q", diagnostic.FileEncoding)
		}
		if filepath.Base(path) == names[1] && diagnostic.FileEncoding != "" {
			t.Fatalf("replacement filename encoding = %q", diagnostic.FileEncoding)
		}
	}
	for _, name := range names {
		if !seen[name] {
			t.Fatalf("missing filename %q in %s", name, stdout.String())
		}
	}
}

func TestAuditOutcomeFileRoundTripsNonUTF8Paths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames are UTF-16")
	}
	root := t.TempDir()
	for index, name := range []string{"\xfe.erb", "\ufffd.erb", "%FE.erb"} {
		source := "@MAIN_" + string(rune('A'+index)) + "\n#DIM USER_N\nUSER_N = 0\nIF USER_N == 0\nPRINTL sample\nENDIF\nRETURN\n"
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, audits, err := analyzer.AnalyzeWithOptionsAudits(root, analyzer.Options{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, outcome := range audits.ProofOutcomes {
		seen[outcome.File] = true
	}
	if len(seen) != 3 {
		t.Fatalf("missing source outcomes: %v", seen)
	}
	path := filepath.Join(t.TempDir(), "outcomes.jsonl")
	if err := writeJSONLines(path, audits.ProofOutcomes); err != nil {
		t.Fatal(err)
	}
	if err := verifyOutcomeFile(path, root); err != nil {
		t.Fatal(err)
	}
}
