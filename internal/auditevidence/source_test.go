package auditevidence

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestOutcomeVerifierUsesRecordedEngineAndLegacyConfig(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	raw := []byte("@MAIN\n;\xc3\xa9\nRETURN\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOutcomeVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = verifier.Close() })
	var legacy OutcomeRecord
	for _, engine := range []string{"emuera-1824", "emuera-em"} {
		decoded, _, err := frontend.DecodeForEngine(raw, engine)
		if err != nil {
			t.Fatal(err)
		}
		outcome := makeOutcome(t, root, path, fmt.Sprintf("%x", sha256.Sum256([]byte(decoded))))
		outcome.Engine = engine
		if err := verifier.Verify(outcome); err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		if engine == "emuera-1824" {
			legacy = outcome
		}
	}
	legacy.Engine = "invalid"
	if err := verifier.Verify(legacy); err == nil {
		t.Fatal("unknown source engine accepted")
	}
	legacy.Engine = ""
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("engine=emuera-1824\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOutcomes(root, []OutcomeRecord{legacy}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyOutcomesRejectsMissingRootAndEscapingSource(t *testing.T) {
	if _, err := NewOutcomeVerifier(""); err == nil {
		t.Fatal("empty root accepted")
	}
	if err := VerifyOutcomes("", nil); err == nil {
		t.Fatal("missing root bypassed for empty records")
	}
	var absent *OutcomeVerifier
	if err := absent.Verify(OutcomeRecord{}); err == nil {
		t.Fatal("nil verifier accepted a record")
	}
	verifier, err := NewOutcomeVerifier(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = verifier.Close() })
	if err := verifier.Verify(OutcomeRecord{File: "../outside.erb"}); err == nil {
		t.Fatal("escaping source accepted")
	}
}

func TestVerifyOutcomesReopensAndDecodesSource(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	raw := append([]byte{0xef, 0xbb, 0xbf}, []byte("@MAIN\nRETURN\n")...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	decoded := "@MAIN\nRETURN\n"
	digest := sha256.Sum256([]byte(decoded))
	fields := model.AuditIdentityFields{File: path, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	identity, err := model.AuditIdentity(root, fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyOutcomes(root, []OutcomeRecord{{Identity: identity, File: path, Line: 1, Column: 1, Kind: fields.Kind, Code: fields.Code, Expression: fields.Expression, SourceSHA: fmt.Sprintf("%x", digest)}}); err != nil {
		t.Fatal(err)
	}
	bad := []OutcomeRecord{{Identity: identity, File: path, Line: 1, Column: 1, Kind: fields.Kind, Code: fields.Code, Expression: fields.Expression, SourceSHA: "0000000000000000000000000000000000000000000000000000000000000000"}}
	if err := VerifyOutcomes(root, bad); err == nil {
		t.Fatal("stale digest accepted")
	}
}

func TestVerifyOutcomesSupportsAllSourceEncodings(t *testing.T) {
	root := t.TempDir()
	decoded := "@MAIN\nPRINTL 日本\n"
	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "utf8", raw: []byte(decoded)},
		{name: "utf8-bom", raw: append([]byte{0xef, 0xbb, 0xbf}, []byte(decoded)...)},
		{name: "utf16le", raw: utf16Bytes(decoded, false)},
		{name: "utf16be", raw: utf16Bytes(decoded, true)},
		{name: "cp932", raw: []byte("@MAIN\nPRINTL \x93\xfa\x96\x7b\n")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(root, test.name, "main.erb")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, test.raw, 0o600); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(decoded))
			outcome := makeOutcome(t, root, path, fmt.Sprintf("%x", digest))
			if err := VerifyOutcomes(root, []OutcomeRecord{outcome}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifyOutcomesRejectsForgedAndMalformedEvidence(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "nested", "main.erb")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	decoded := "@MAIN\nRETURN\n"
	if err := os.WriteFile(path, []byte(decoded), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(decoded))
	valid := makeOutcome(t, root, path, fmt.Sprintf("%x", digest))
	wrongBasename := replaceOutcome(valid, func(v *OutcomeRecord) { v.File = "main.erb" })
	wrongBasename.Identity = identityForOutcome(t, root, wrongBasename)
	missing := replaceOutcome(valid, func(v *OutcomeRecord) { v.File = "missing.erb" })
	missing.Identity = identityForOutcome(t, root, missing)
	for name, mutated := range map[string]OutcomeRecord{
		"wrong hex":       replaceOutcome(valid, func(v *OutcomeRecord) { v.SourceSHA = "not-a-digest" }),
		"forged identity": replaceOutcome(valid, func(v *OutcomeRecord) { v.Code = "ERA146" }),
		"same basename":   wrongBasename,
		"missing file":    missing,
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyOutcomes(root, []OutcomeRecord{mutated}); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}

func TestVerifyOutcomesRejectsDecodeFailureAndSourceMutation(t *testing.T) {
	root := t.TempDir()
	badPath := filepath.Join(root, "bad.erb")
	if err := os.WriteFile(badPath, []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOutcomes(root, []OutcomeRecord{makeOutcome(t, root, badPath, "0000000000000000000000000000000000000000000000000000000000000000")}); err == nil {
		t.Fatal("undecodable source accepted")
	}
	path := filepath.Join(root, "mutable.erb")
	decoded := "@MAIN\nRETURN\n"
	if err := os.WriteFile(path, []byte(decoded), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(decoded))
	outcome := makeOutcome(t, root, path, fmt.Sprintf("%x", digest))
	if err := os.WriteFile(path, []byte("@MAIN\nRETURN 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOutcomes(root, []OutcomeRecord{outcome}); err == nil {
		t.Fatal("mutated source accepted")
	}
}

func TestOutcomeVerifierCachesSourceButChecksConflictingDigest(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	decoded := "@MAIN\nRETURN\n"
	if err := os.WriteFile(path, []byte(decoded), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(decoded))
	valid := makeOutcome(t, root, path, fmt.Sprintf("%x", digest))
	conflict := replaceOutcome(valid, func(v *OutcomeRecord) {
		v.SourceSHA = "1111111111111111111111111111111111111111111111111111111111111111"
	})
	verifier, err := NewOutcomeVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = verifier.Close() })
	if err := verifier.Verify(valid); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(conflict); err == nil {
		t.Fatal("conflicting duplicate digest accepted")
	}
}

func TestOutcomeVerifierSymlinkBoundary(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "game")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	source := []byte("@MAIN\nRETURN\n")
	inside, outside := filepath.Join(root, "real.erb"), filepath.Join(parent, "outside.erb")
	for _, path := range []string{inside, outside} {
		if err := os.WriteFile(path, source, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(source))
	for _, test := range []struct {
		name, target string
		valid        bool
	}{
		{"relative.erb", "real.erb", true}, {"absolute.erb", inside, true},
		{"escape.erb", "../outside.erb", true}, {"escape-absolute.erb", outside, true},
		{"missing.erb", "absent.erb", false}, {"cycle.erb", "cycle.erb", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(root, test.name)
			if err := os.Symlink(test.target, path); err != nil {
				t.Fatal(err)
			}
			err := VerifyOutcomes(root, []OutcomeRecord{makeOutcome(t, root, path, digest)})
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v: %v", test.valid, err)
			}
		})
	}
}

func TestOutcomeVerifierSingleFileTarget(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	source := []byte("@MAIN\nRETURN\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(source))
	outcome := makeOutcome(t, path, path, digest)
	if err := VerifyOutcomes(path, []OutcomeRecord{outcome}); err != nil {
		t.Fatalf("single-file target: %v", err)
	}
}

func TestOutcomeVerifierSymlinkRootNormalizesTrailingSlash(t *testing.T) {
	parent := t.TempDir()
	physical := filepath.Join(parent, "physical")
	if err := os.Mkdir(physical, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physical, "main.erb")
	source := []byte("@MAIN\nRETURN\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(physical, link); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(source))
	outcome := makeOutcome(t, physical, path, digest)
	for _, root := range []string{link, link + string(filepath.Separator)} {
		if err := VerifyOutcomes(root, []OutcomeRecord{outcome}); err != nil {
			t.Fatalf("root %q: %v", root, err)
		}
	}
}

func makeOutcome(t *testing.T, root, path, digest string) OutcomeRecord {
	t.Helper()
	fields := model.AuditIdentityFields{File: path, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	identity, err := model.AuditIdentity(root, fields)
	if err != nil {
		t.Fatal(err)
	}
	return OutcomeRecord{Identity: identity, File: path, Line: 1, Column: 1, Kind: fields.Kind, Code: fields.Code, Expression: fields.Expression, SourceSHA: digest}
}

func replaceOutcome(value OutcomeRecord, mutate func(*OutcomeRecord)) OutcomeRecord {
	mutated := value
	mutate(&mutated)
	return mutated
}

func identityForOutcome(t *testing.T, root string, outcome OutcomeRecord) string {
	t.Helper()
	identity, err := model.AuditIdentity(root, model.AuditIdentityFields{
		File: outcome.File, Line: outcome.Line, Column: outcome.Column,
		Kind: outcome.Kind, Code: outcome.Code, Expression: outcome.Expression,
	})
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func utf16Bytes(text string, bigEndian bool) []byte {
	units := utf16.Encode([]rune(text))
	result := make([]byte, 2+2*len(units))
	if bigEndian {
		result[0], result[1] = 0xfe, 0xff
	} else {
		result[0], result[1] = 0xff, 0xfe
	}
	for i, unit := range units {
		if bigEndian {
			binary.BigEndian.PutUint16(result[2+2*i:], unit)
		} else {
			binary.LittleEndian.PutUint16(result[2+2*i:], unit)
		}
	}
	return result
}

func TestOutcomeVerifierUsesDiscoveredSymlinkSources(t *testing.T) {
	parent := t.TempDir()
	root, external := filepath.Join(parent, "game"), filepath.Join(parent, "source")
	for _, directory := range []string{root, external} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(external, filepath.Join(root, "ERB")); err != nil {
		t.Fatal(err)
	}
	data := []byte("@MAIN\nRETURN\n")
	if err := os.WriteFile(filepath.Join(external, "main.erb"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ERB", "main.erb")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	outcome := makeOutcome(t, root, path, digest)
	if err := VerifyOutcomes(root, []OutcomeRecord{outcome}); err != nil {
		t.Fatalf("discovered source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckignore"), []byte("ERB/main.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOutcomes(root, []OutcomeRecord{outcome}); err == nil {
		t.Fatal("excluded source was accepted")
	}
}

func TestOutcomeVerifierUsesReplayEncodingAndChecksConfiguration(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	raw := []byte("@MAIN\n;\x81\x41\nRETURN\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOutcomeVerifier(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = verifier.Close() })
	var outcomes []OutcomeRecord
	for _, encoding := range []string{"cp949", "cp932"} {
		options := model.Config{Engine: "emuera-em", World: "closed", Encoding: encoding}
		resolved, err := frontend.ResolveConfig(root, options)
		if err != nil {
			t.Fatal(err)
		}
		decoded, _, err := frontend.DecodeForEngineWithEncoding(raw, options.Engine, options.Encoding)
		if err != nil {
			t.Fatal(err)
		}
		outcome := makeOutcome(t, root, path, fmt.Sprintf("%x", sha256.Sum256([]byte(decoded))))
		outcome.Engine = options.Engine
		outcome.Replay = model.NewAuditReplayContext(options, resolved)
		outcomes = append(outcomes, outcome)
		if err := verifier.Verify(outcome); err != nil {
			t.Fatalf("%s: %v", encoding, err)
		}
	}
	if outcomes[0].SourceSHA == outcomes[1].SourceSHA {
		t.Fatal("fixture did not distinguish encodings")
	}
	forged := outcomes[0]
	forged.Replay = model.NewAuditReplayContext(model.Config{Engine: "emuera-em", World: "open", Encoding: "cp949"}, model.Config{})
	if err := verifier.Verify(forged); err == nil {
		t.Fatal("changed replay world and digest accepted")
	}
	forged = outcomes[0]
	forged.Replay = model.NewAuditReplayContext(model.Config{Engine: "emuera-em", World: "closed", Encoding: "cp932"}, model.Config{})
	if err := verifier.Verify(forged); err == nil {
		t.Fatal("changed replay encoding and digest accepted")
	}
}
