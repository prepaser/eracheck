package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

const testGameBaseCSV = "CSV/GameBase.csv"

func TestLoadGameBaseDefaultCharacterEvidence(t *testing.T) {
	root := t.TempDir()
	source := "タイトル,example\n最初からいるキャラ,2 ; comment\n"
	path := filepath.Join(root, "CSV", "GameBase.CsV")
	writeFrontendFile(t, path, source)

	evidence := loadGameBaseDefaultCharacterEvidence(root, "emuera-em", "utf-8")
	digest := sha256.Sum256([]byte(source))
	if evidence.Identity != path || evidence.Source != source || evidence.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("evidence = %#v", evidence)
	}
	if value, ok := parseGameBaseDefaultCharacter(evidence.Source); !ok || value != 2 {
		t.Fatalf("default character = %d, %v", value, ok)
	}
}

func TestGameBaseReadsCRSeparatedRows(t *testing.T) {
	value, ok := parseGameBaseDefaultCharacter("タイトル,example\r最初からいるキャラ,2\r")
	if !ok || value != 2 {
		t.Fatalf("value=%d ok=%v", value, ok)
	}
}

func TestGameBaseReadsContinuationRows(t *testing.T) {
	root := t.TempDir()
	source := "{\n最初からいるキャラ,1\n}\n"
	writeFrontendFile(t, filepath.Join(root, testGameBaseCSV), source)
	evidence := loadGameBaseDefaultCharacterEvidence(root, "emuera-em", "utf-8")
	if value, ok := parseGameBaseDefaultCharacter(evidence.Source); !ok || value != 1 {
		t.Fatalf("continuation GameBase = %d, %v; evidence=%#v", value, ok, evidence)
	}
}

func TestGameBaseUsesRuntimeIntegerFallback(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		value  int64
		ok     bool
	}{
		{name: "ASCII whitespace", source: "最初からいるキャラ, 2 \n", value: 2, ok: true},
		{name: "leading ASCII space", source: "  最初からいるキャラ,2\n", value: 2, ok: true},
		{name: "leading tab", source: "\t最初からいるキャラ,2\n", value: 2, ok: true},
		{name: "numeric prefix", source: "最初からいるキャラ,2junk\n", value: 2, ok: true},
		{name: "negative with comment", source: "最初からいるキャラ,-1 ; note\n", value: 0, ok: true},
		{name: "leading space with comment", source: "最初からいるキャラ, 2 ; note\n", value: 0, ok: true},
		{name: "plain negative", source: "最初からいるキャラ,-1\n", value: -1, ok: true},
		{name: "unspaced positive with comment", source: "最初からいるキャラ,2 ; note\n", value: 2, ok: true},
		{name: "comment in following field", source: "最初からいるキャラ,-1,; note\n", value: -1, ok: true},
		{name: "supplementary digit after prefix", source: "最初からいるキャラ,2𝟎junk\n", value: 2, ok: true},
		{name: "supplementary digit prefix", source: "最初からいるキャラ,𝟎junk\n", value: 0, ok: true},
		{name: "whitespace before junk is not a prefix", source: "最初からいるキャラ, 2junk\n", value: 0, ok: true},
		{name: "NBSP prefix is not whitespace", source: "最初からいるキャラ,\u00a02\n", value: 0, ok: true},
		{name: "overflow prefix", source: "最初からいるキャラ,9223372036854775808junk\n", value: 0, ok: true},
		{name: "long overflow prefix", source: "最初からいるキャラ,999999999999999999999999999999junk\n", value: 0, ok: true},
		{name: "invalid value", source: "最初からいるキャラ,no\n", value: 0, ok: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, ok := parseGameBaseDefaultCharacter(test.source)
			if value != test.value || ok != test.ok {
				t.Fatalf("parseGameBaseDefaultCharacter() = %d, %v; want %d, %v", value, ok, test.value, test.ok)
			}
		})
	}
}

func TestGameBaseLinePrefixFollowsRuntimeFullSpacePolicy(t *testing.T) {
	source := "　最初からいるキャラ,2\n"
	if value, ok := parseGameBaseDefaultCharacterWithPolicy(source, model.TriEnabled); !ok || value != 2 {
		t.Fatalf("enabled full-width space = %d, %v", value, ok)
	}
	if _, ok := parseGameBaseDefaultCharacterWithPolicy(source, model.TriDisabled); ok {
		t.Fatal("disabled full-width space was accepted")
	}
	if _, ok := parseGameBaseDefaultCharacterWithPolicy(source, model.TriUnknown); ok {
		t.Fatal("unknown full-width space policy was certified")
	}
	if value, ok := parseGameBaseDefaultCharacterWithPolicy("　  最初からいるキャラ,1\n", model.TriEnabled); !ok || value != 1 {
		t.Fatalf("mixed full-width/ASCII prefix = %d, %v", value, ok)
	}
}

func TestCommonGameBaseDecodeAmbiguityDoesNotPublishEvidence(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, testGameBaseCSV)
	writeFrontendFile(t, path, "最初からいるキャラ,2 ; α\n")
	if evidence := loadGameBaseDefaultCharacterEvidence(root); evidence != (model.GameBaseDefaultCharacterEvidence{}) {
		t.Fatalf("ambiguous common GameBase published evidence: %#v", evidence)
	}
}

func TestLoadGameBaseDefaultCharacterEvidenceFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name  string
		files map[string]string
		valid bool
	}{
		{"single-key", map[string]string{testGameBaseCSV: "最初からいるキャラ,1\n"}, true},
		{"missing", nil, false},
		{"missing-key", map[string]string{testGameBaseCSV: "タイトル,x\n"}, false},
		{"duplicate-key", map[string]string{testGameBaseCSV: "最初からいるキャラ,1\n最初からいるキャラ,2\n"}, false},
		{"duplicate-key-with-leading-space", map[string]string{testGameBaseCSV: "最初からいるキャラ,2\n  最初からいるキャラ,1\n"}, false},
		{"case-collision", map[string]string{testGameBaseCSV: "最初からいるキャラ,1\n", "csv/gamebase.CSV": "最初からいるキャラ,2\n"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for path, source := range test.files {
				writeFrontendFile(t, filepath.Join(root, path), source)
			}
			if test.name == "case-collision" {
				first, err := os.Stat(filepath.Join(root, testGameBaseCSV))
				if err != nil {
					t.Fatal(err)
				}
				second, err := os.Stat(filepath.Join(root, "csv", "gamebase.CSV"))
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(first, second) {
					t.Skip("case-insensitive filesystem cannot create both paths")
				}
			}
			evidence := loadGameBaseDefaultCharacterEvidence(root, "emuera-em", "utf-8")
			if test.valid {
				if evidence.Identity != filepath.Join(root, testGameBaseCSV) || evidence.Source != test.files[testGameBaseCSV] {
					t.Fatalf("valid evidence = %#v", evidence)
				}
			} else if evidence != (model.GameBaseDefaultCharacterEvidence{}) {
				t.Fatalf("invalid evidence = %#v", evidence)
			}
		})
	}
}

func TestAnalyzeReportsGameBaseDecodeFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, testGameBaseCSV)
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
		if candidate.Code == "ERA001" && filepath.Base(candidate.At.File) == "GameBase.csv" {
			return
		}
	}
	t.Fatalf("missing GameBase decode diagnostic: %#v", result.Candidates)
}

func TestAnalyzeReportsGameBaseReadFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "CSV", "bad"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bad", filepath.Join(root, "CSV", "GameBase.csv")); err != nil {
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
		if candidate.Code == "ERA000" && filepath.Base(candidate.At.File) == "GameBase.csv" {
			return
		}
	}
	t.Fatalf("missing GAMEBASE.CSV ERA000: %#v", result.Candidates)
}
