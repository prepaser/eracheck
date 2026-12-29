package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/pathencoding"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/model"
)

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestTextDiagnosticEscapesControlCharacters(t *testing.T) {
	result := analyzer.Result{Diagnostics: []analyzer.Diagnostic{{
		File: "line\nbreak.erb", Line: 2, Column: 1, Severity: analyzer.Error, Code: "ERA000", Message: "bad\rinput",
	}}}
	var stdout, stderr bytes.Buffer
	if code := writeResult(&stdout, &stderr, "text", result); code != 0 {
		t.Fatalf("write result: %d %s", code, &stderr)
	}
	if strings.Count(stdout.String(), "\n") != 2 || !strings.Contains(stdout.String(), `line\nbreak.erb`) || !strings.Contains(stdout.String(), `bad\rinput`) {
		t.Fatalf("broken diagnostic record: %q", stdout.String())
	}
}

func TestJSONDiagnosticPathEscapesInvalidUTF8(t *testing.T) {
	invalid := string([]byte{'/', 0xfe, '.', 'E', 'R', 'B'})
	result := analyzer.Result{Diagnostics: []analyzer.Diagnostic{{
		File: invalid, Line: 1, Column: 1, Severity: analyzer.Error, Code: "ERA000", Message: "bad",
	}}}
	encoded, err := json.Marshal(toJSONResult(result))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Diagnostics []struct {
			File         string `json:"file"`
			FileEncoding string `json:"fileEncoding"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Diagnostics) != 1 {
		t.Fatalf("diagnostics = %#v", decoded.Diagnostics)
	}
	if got := decoded.Diagnostics[0].File; got != "/%FE.ERB" {
		t.Fatalf("file = %q, want /%%FE.ERB", got)
	}
	if got := decoded.Diagnostics[0].FileEncoding; got != "percent-byte" {
		t.Fatalf("fileEncoding = %q, want percent-byte", got)
	}

	valid := analyzer.Result{
		Analysis: &model.AnalysisInfo{Level: "light", Skipped: []string{"summaries"}},
		Diagnostics: []analyzer.Diagnostic{{
			File: "é.erb", Proof: &analyzer.Proof{Kind: "condition", Facts: []string{"X=0"}},
		}},
	}
	encoded, err = json.Marshal(toJSONResult(valid))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "fileEncoding") || !strings.Contains(string(encoded), "é.erb") {
		t.Fatalf("valid UTF-8 path was changed: %s", encoded)
	}
	plain, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if err := json.Unmarshal(plain, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("valid JSON shape changed: got %s want %s", encoded, plain)
	}
}

func TestJSONDiagnosticPathsDistinguishInvalidBytes(t *testing.T) {
	dir := t.TempDir()
	paths := []string{
		filepath.Join(dir, string([]byte{0xfe, '.', 'E', 'R', 'B'})),
		filepath.Join(dir, string([]byte{0xff, '.', 'E', 'R', 'B'})),
		filepath.Join(dir, "%FE.ERB"),
	}
	for index, file := range paths {
		name := []byte("@ONE")
		if index == 1 {
			name = []byte("@TWO")
		} else if index == 2 {
			name = []byte("@THREE")
		}
		if err := os.WriteFile(file, append(name, '\n', 'P', 'R', 'I', 'N', 'T', 'V', ' ', '1', '/', '0', '\n', 'R', 'E', 'T', 'U', 'R', 'N', '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-format", "json", "-engine", "emuera-em", dir}, &stdout, &stderr); code != 1 {
		t.Fatalf("run code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var result struct {
		Diagnostics []struct {
			File         string `json:"file"`
			FileEncoding string `json:"fileEncoding"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Diagnostics) != len(paths) {
		t.Fatalf("diagnostics=%d, want %d: %s", len(result.Diagnostics), len(paths), stdout.String())
	}
	seen := make(map[string]int, len(result.Diagnostics))
	for _, diagnostic := range result.Diagnostics {
		seen[diagnostic.File+"\x00"+diagnostic.FileEncoding]++
	}
	for _, original := range paths {
		encoded, encoding := pathencoding.Encode(original)
		if seen[encoded+"\x00"+encoding] != 1 {
			t.Fatalf("path %q encoded as (%q,%q), got %v", original, encoded, encoding, seen)
		}
		if encoding == "percent-byte" && decodePercentBytes(encoded) != original {
			t.Fatalf("path %q did not round-trip through %q", original, encoded)
		}
	}
	if seen[paths[2]+"\x00"] != 1 {
		t.Fatalf("literal percent path was marked encoded: %v", seen)
	}
}

func decodePercentBytes(path string) string {
	decoded := make([]byte, 0, len(path))
	for index := 0; index < len(path); index++ {
		if path[index] == '%' && index+2 < len(path) {
			if value, err := hex.DecodeString(path[index+1 : index+3]); err == nil {
				decoded = append(decoded, value[0])
				index += 2
				continue
			}
		}
		decoded = append(decoded, path[index])
	}
	return string(decoded)
}

func TestValues(t *testing.T) {
	var values values
	if err := values.Set("debug"); err != nil {
		t.Fatal(err)
	}
	if err := values.Set("FEATURE"); err != nil {
		t.Fatal(err)
	}
	got := values.mapValues(true)
	if !got["DEBUG"] || !got["FEATURE"] {
		t.Fatalf("%v", got)
	}
	if got := values.mapValues(false); !got["debug"] || got["DEBUG"] {
		t.Fatalf("builtin spelling changed: %v", got)
	}
}

func TestRunCallArgumentSlots(t *testing.T) {
	dir := t.TempDir()
	source := `@ENTRY
CALLFORM FOO, 1, 2,
CALLFORM FOO, 1, 2
CALL FOO, 1, 2,
CALLFORM FOO(1, 2,)
CALLFORM FOO, 1, 2,,
CALLFORM FOO,, 1, 2
CALLFORM FOO, 1,, 2
CALLFORM FOO, 1, 2, 3
CALL FOO,, 1, 2
CALL FOO, 1, 2,,
TRYCALLFORM FOO, 1, 2,
CALLFORM TEXT(@"{STRLENS(")")}", 2,)
CALL TEXT(@"{STRLENS(")")}", 2,)
JUMPFORM FOO, 1, 2,
@FOO, ARG, ARG:1
RETURN 0
@TEXT, ARGS, ARG:1
RETURN 0
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			var out, stderr bytes.Buffer
			args := []string{"-engine", engine, "-analysis-level", level, "-format", "json", dir}
			if code := run(args, &out, &stderr); code != 0 {
				t.Fatalf("%s/%s: exit %d: %s", engine, level, code, stderr.String())
			}
			var result jsonResult
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, d := range result.Diagnostics {
				if d.Code != "ERA139" || !strings.Contains(d.Message, "passes 3 arguments") {
					t.Fatalf("%s/%s: unexpected diagnostic %+v", engine, level, d)
				}
				lines = append(lines, d.Line)
			}
			if !reflect.DeepEqual(lines, []int{6, 7, 8, 9, 10, 11}) {
				t.Fatalf("%s/%s: ERA139 lines = %v", engine, level, lines)
			}
		}
	}
}

func TestRunConfiguredBuiltinRespectsExactFunctionNames(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		for _, projectConfig := range []bool{false, true} {
			t.Run(level+"/"+map[bool]string{false: "cli", true: "config"}[projectConfig], func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				source := "@MAIN\n#DIMS USER_TARGET\nUSER_TARGET '= \"foo\"\nCALL foo\nCALLFORM %USER_TARGET%\nRETURN\n"
				if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				args := []string{"-world", "closed", "-format", "json", "-analysis-level", level}
				if projectConfig {
					if err := os.WriteFile(filepath.Join(dir, ".eracheckrc"), []byte("builtin=foo\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					args = append(args, "-builtin", "foo")
				}
				args = append(args, dir)
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != 0 || strings.Contains(stdout.String(), "ERA100") {
					t.Fatalf("code=%d output=%s stderr=%s", code, stdout.String(), stderr.String())
				}
			})
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte("@MAIN\nCALL foo\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-world", "closed", "-format", "json", "-builtin", "FOO", dir}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "ERA100") {
		t.Fatalf("exact mismatch code=%d output=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestSARIF(t *testing.T) {
	r := analyzer.Result{Diagnostics: []analyzer.Diagnostic{{File: testMainFile, Line: 3, Column: 2, Severity: analyzer.Warn, Code: "ERA999", Message: "example"}}}
	b, err := json.Marshal(sarif(r))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID               string `json:"id"`
						Name             string `json:"name"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "2.1.0" || len(decoded.Runs) != 1 || len(decoded.Runs[0].Results) != 1 || decoded.Runs[0].Results[0].RuleID != "ERA999" || decoded.Runs[0].Results[0].Level != "warning" {
		t.Fatalf("%s", b)
	}

	known := analyzer.Result{Diagnostics: []analyzer.Diagnostic{{Severity: analyzer.Warn, Code: "ERA200"}}}
	b, err = json.Marshal(sarif(known))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	rules := decoded.Runs[0].Tool.Driver.Rules
	if len(rules) != 1 || rules[0].ID != "ERA200" || rules[0].Name == "ERA200" || rules[0].ShortDescription.Text == "" {
		t.Fatalf("%s", b)
	}
}

func TestSARIFArtifactURI(t *testing.T) {
	type uriCase struct{ name, want string }
	tests := []uriCase{
		{name: "main.erb", want: "main.erb"},
		{name: "dir/name with space.erb", want: "dir/name%20with%20space.erb"},
	}
	if os.PathSeparator == '/' {
		tests = append(tests, []uriCase{
			{name: "/tmp/name#part.erb", want: "file:///tmp/name%23part.erb"},
			{name: "/tmp/a\\b.erb", want: "file:///tmp/a%5Cb.erb"},
			{name: "//server/share/name.erb", want: "file:////server/share/name.erb"},
			{name: "C:/work/main.erb", want: "./C:/work/main.erb"},
			{name: `C:\work\main.erb`, want: "./C:%5Cwork%5Cmain.erb"},
		}...)
	} else {
		tests = append(tests, []uriCase{
			{name: "//server/share/name.erb", want: "file://server/share/name.erb"},
			{name: `C:\work\name#part.erb`, want: "file:///C:/work/name%23part.erb"},
			{name: `\\server\share\name.erb`, want: "file://server/share/name.erb"},
			{name: `\\?\C:\work\name.erb`, want: "file:///C:/work/name.erb"},
			{name: `\\?\UNC\server\share\name.erb`, want: "file://server/share/name.erb"},
			{name: "//?/C:/work/name.erb", want: "file:///C:/work/name.erb"},
			{name: "//?/UNC/server/share/name.erb", want: "file://server/share/name.erb"},
		}...)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sarifArtifactURI(test.name); got != test.want {
				t.Fatalf("sarifArtifactURI(%q) = %q, want %q", test.name, got, test.want)
			}
		})
	}
}

func TestExcludeValuesRejectsAbsolutePaths(t *testing.T) {
	for _, pattern := range []string{`\outside`, `\\server\share`, "/outside", `C:\outside`, `C:outside`} {
		var values excludeValues
		if err := values.Set(pattern); err == nil || len(values) != 0 {
			t.Errorf("absolute pattern %q: values=%v err=%v", pattern, values, err)
		}
	}
	var values excludeValues
	if err := values.Set(`ERB\patch\**`); err != nil {
		t.Fatalf("relative Windows pattern: %v", err)
	}
}

func TestRunVersion(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run([]string{"-version"}, &out, &stderr); code != 0 || out.String() != "eracheck "+strings.TrimSpace(versionText)+"\n" || stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if code := run([]string{"-version"}, errorWriter{}, &stderr); code != 2 || !strings.Contains(stderr.String(), writeOutputError) {
		t.Fatalf("write failure: %d %q", code, stderr.String())
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{testFormatFlag, "invalid", testSourceFile},
		{testFailLevelFlag, "invalid", testSourceFile},
		{testPrintLevelFlag, "invalid", testSourceFile},
		{"-analysis-level", "invalid", testSourceFile},
		{testListRulesFlag, testExplainFlag, "ERA200"},
		{testFormatFlag, "sarif", testListRulesFlag},
		{testExcludeFlag, "[", testSourceFile},
		{testExcludeFlag, "", testSourceFile},
		{testExcludeFlag, "inside/../../outside", testSourceFile},
		{testExcludeFlag, "C:outside", testSourceFile},
		{"-builtin", "", testSourceFile},
		{"-version", testSourceFile},
		{"-version", testListRulesFlag},
		{"-version", testFormatFlag, "json"},
		{"-version", "-engine", "unknown"},
		{"-list-rules", "-world", "unknown"},
		{"-explain", ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
}

func TestAnalysisLevelOption(t *testing.T) {
	for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
		options, code := parseOptions([]string{"-analysis-level", " " + strings.ToUpper(level) + " ", testSourceFile}, &bytes.Buffer{})
		if code != -1 || options.analysisLevel != level {
			t.Fatalf("level=%q code=%d parsed=%q", level, code, options.analysisLevel)
		}
	}
	options, code := parseOptions([]string{testSourceFile}, &bytes.Buffer{})
	if code != -1 || options.analysisLevel != "" {
		t.Fatalf("default code=%d level=%q", code, options.analysisLevel)
	}
	for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
		if _, err := model.NormalizeAnalysisLevel(level); err != nil {
			t.Fatalf("valid level rejected: %s", level)
		}
	}
}

func TestRunAnalysisLevelControlsStages(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte(testUnreachableFunction), 0644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-analysis-level", "minimal", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if got := stdout.String(); strings.Contains(got, "ERA200") || !strings.Contains(got, "analysis level: minimal") || !strings.Contains(got, "local-flow") {
		t.Fatalf("minimal output=%q", got)
	}
}

func TestAnalysisLevelDefaultAndProjectOverride(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(testUnreachableFunction), 0o600); err != nil {
		t.Fatal(err)
	}
	var implicit, explicit, stderr bytes.Buffer
	if code := run([]string{"-format", "json", "-proofs", root}, &implicit, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if code := run([]string{"-analysis-level", "full", "-format", "json", "-proofs", root}, &explicit, &stderr); code != 0 || !bytes.Equal(implicit.Bytes(), explicit.Bytes()) {
		t.Fatalf("explicit full changed default output: %d %s", code, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("analysis-level=minimal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"", "full"} {
		args := []string{"-format", "json", "-fail-level", "warn", "-print-level", "none"}
		want := 0
		if level != "" {
			args = append(args, "-analysis-level", level)
			want = 1
		}
		var output bytes.Buffer
		if code := run(append(args, root), &output, &stderr); code != want {
			t.Fatalf("level %q exit=%d want=%d: %s", level, code, want, stderr.String())
		}
		var result analyzer.Result
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Warnings != 0 || (result.Analysis != nil) != (level == "") {
			t.Fatalf("filter or config precedence changed: %+v", result)
		}
	}
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-h"}, &stdout, &stderr); code != 0 || !bytes.Contains(stderr.Bytes(), []byte("usage:")) {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
}

func TestRunFailLevel(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte(testUnreachableFunction), 0644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{path}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("default exit code = %d", code)
	}
	if code := run([]string{testFailLevelFlag, "warn", path}, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("warn exit code = %d", code)
	}
	if code := run([]string{testFailLevelFlag, "none", path}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("none exit code = %d", code)
	}
}

func TestRunStructuredOutput(t *testing.T) {
	for _, test := range []struct{ name, source string }{
		{"empty", "@MAIN\n"},
		{"summary", "@MAIN\nIF F(0)!=1\nPRINTL text\nENDIF\n@F(ARG)\n#FUNCTION\nIF ARG==0\nRETURNF 1\nELSE\nRETURNF 2\nENDIF\n"},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, testMainFile)
		if err := os.WriteFile(path, []byte(test.source), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{"json", "sarif"} {
			t.Run(test.name+"/"+format, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				if code := run([]string{testFormatFlag, format, path}, &stdout, &stderr); code != 0 {
					t.Fatalf(testCLIErrorFormat, code, stderr.String())
				}
				var output map[string]any
				if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
					t.Fatalf("invalid JSON: %v: %s", err, stdout.Bytes())
				}
				if format == "json" && (output["schemaVersion"] != float64(1) || output["files"] != float64(1)) ||
					format == "sarif" && output["version"] != "2.1.0" {
					t.Fatalf("%v", output)
				}
			})
		}
	}
}

func TestRunReportsIncompleteInputsWithFilteredDiagnostics(t *testing.T) {
	root := t.TempDir()
	erb, csv := filepath.Join(root, "ERB"), filepath.Join(root, "CSV")
	for _, dir := range []string{erb, csv} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(erb, testMainFile), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "broken.erb"), []byte{0xff, 0xfe, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing.csv", filepath.Join(csv, "CFLAG.csv")); err != nil {
		t.Skip(err)
	}
	for _, format := range []string{"text", "json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if status := run([]string{testFormatFlag, format, "-print-level", "none", testFailLevelFlag, "none", root}, &stdout, &stderr); status != 0 {
				t.Fatalf(testCLIErrorFormat, status, stderr.String())
			}
			want := []string{`"incompleteSources":true`, `"incompleteAuxiliaryData":true`, `"analyzedFiles":1`}
			if format == "text" {
				want = []string{"checked 1 files", "incomplete sources", "incomplete auxiliary data"}
			} else if format == "json" {
				want = append(want, `"files":2`, `"diagnostics":[]`)
			}
			for _, value := range want {
				if !strings.Contains(stdout.String(), value) {
					t.Errorf("missing %q in %s", value, stdout.String())
				}
			}
		})
	}
}

func TestRunLegacyVersionDependentNameIsUncertain(t *testing.T) {
	path := filepath.Join(t.TempDir(), testMainFile)
	if err := os.WriteFile(path, []byte("\ufeff@MAIN\n#DIM USER_ƛ\n#DIM USER_Ƛ\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"emuera-1824", "common", "emuera-em"} {
		t.Run(engine, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if status := run([]string{"-engine", engine, testFailLevelFlag, "none", path}, &stdout, &stderr); status != 0 {
				t.Fatalf(testCLIErrorFormat, status, stderr.String())
			}
			if duplicate := strings.Contains(stdout.String(), "[ERA130]"); duplicate != (engine == "emuera-em") {
				t.Fatal(stdout.String())
			}
		})
	}
}

func TestRunRejectsNegationBeforePostfixMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), testMainFile)
	for _, test := range []struct {
		expression string
		valid      bool
	}{
		{"!USER_X++", false},
		{"!USER_X:0--", false},
		{"!(USER_X)++", false},
		{"!(USER_X++)", true},
		{"+USER_X++", true},
		{"-USER_X++", true},
		{"~USER_X++", true},
	} {
		t.Run(test.expression, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_X,2\nPRINTV " + test.expression + "\nRETURN\n"
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if status := run([]string{testFailLevelFlag, "none", path}, &stdout, &stderr); status != 0 {
				t.Fatalf(testCLIErrorFormat, status, stderr.String())
			}
			if diagnosed := strings.Contains(stdout.String(), "[ERA159]"); diagnosed == test.valid {
				t.Fatal(stdout.String())
			}
		})
	}
}

func TestAnalysisLevelMetadata(t *testing.T) {
	r := analyzer.Result{Analysis: &model.AnalysisInfo{
		Level:   model.AnalysisLevelMedium,
		Skipped: []string{"static-summaries", "form-fixed-point"},
	}}
	var textOut, stderr bytes.Buffer
	if code := writeResult(&textOut, &stderr, "text", r); code != 0 {
		t.Fatalf("text output code=%d stderr=%q", code, stderr.String())
	}
	if got := textOut.String(); !strings.Contains(got, "analysis level: medium") || !strings.Contains(got, "static-summaries, form-fixed-point") {
		t.Fatalf("text output=%q", got)
	}

	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var structured struct {
		Analysis *model.AnalysisInfo `json:"analysis"`
	}
	if err := json.Unmarshal(data, &structured); err != nil || structured.Analysis == nil || structured.Analysis.Level != "medium" {
		t.Fatalf("json analysis=%+v err=%v", structured.Analysis, err)
	}

	sarifData, err := json.Marshal(sarif(r))
	if err != nil {
		t.Fatal(err)
	}
	var sarifOutput struct {
		Runs []struct {
			Properties struct {
				Analysis *model.AnalysisInfo `json:"analysis"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifData, &sarifOutput); err != nil || len(sarifOutput.Runs) != 1 || sarifOutput.Runs[0].Properties.Analysis == nil || sarifOutput.Runs[0].Properties.Analysis.Level != "medium" {
		t.Fatalf("sarif analysis=%s err=%v", sarifData, err)
	}

	full := analyzer.Result{}
	fullText := new(bytes.Buffer)
	if code := writeResult(fullText, &stderr, "text", full); code != 0 || strings.Contains(fullText.String(), "analysis level:") {
		t.Fatalf("full text code=%d output=%q", code, fullText.String())
	}
	fullSARIF, err := json.Marshal(sarif(full))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(fullSARIF), `"properties":{"analysis"`) {
		t.Fatalf("full SARIF unexpectedly includes analysis metadata: %s", fullSARIF)
	}

	fullSkipped := analyzer.Result{Analysis: &model.AnalysisInfo{Level: model.AnalysisLevelFull, Skipped: []string{"form-fixed-point"}}}
	fullSkippedText := new(bytes.Buffer)
	if code := writeResult(fullSkippedText, &stderr, "text", fullSkipped); code != 0 ||
		!strings.Contains(fullSkippedText.String(), "analysis level: full; skipped: form-fixed-point") {
		t.Fatalf("full skipped text code=%d output=%q", code, fullSkippedText.String())
	}
	fullSkippedSARIF, err := json.Marshal(sarif(fullSkipped))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fullSkippedSARIF), `"properties":{"analysis"`) ||
		!strings.Contains(string(fullSkippedSARIF), `"level":"full"`) {
		t.Fatalf("full skipped SARIF is missing analysis metadata: %s", fullSkippedSARIF)
	}
}

func TestRunReportsIncompleteSourcesInAllFormats(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainFile), []byte("@MAIN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(root, "broken.erb")
	if err := os.Symlink("missing.erb", broken); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-format", format, root}, &stdout, &stderr); code != 1 {
				t.Fatalf("exit code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if format == "text" {
				if !strings.Contains(stdout.String(), "analysis: incomplete sources; results are partial") || !strings.Contains(stdout.String(), "ERA000") {
					t.Fatalf("text output=%q", stdout.String())
				}
				return
			}
			var output map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
				t.Fatalf("invalid JSON: %v: %s", err, stdout.Bytes())
			}
			if format == "json" {
				analysis, ok := output["analysis"].(map[string]any)
				if !ok || analysis["incompleteSources"] != true {
					t.Fatalf("analysis metadata=%#v output=%#v", output["analysis"], output)
				}
				return
			}
			runs, ok := output["runs"].([]any)
			if !ok || len(runs) != 1 {
				t.Fatalf("SARIF runs=%#v", output["runs"])
			}
			run, ok := runs[0].(map[string]any)
			if !ok {
				t.Fatalf("SARIF run=%#v", runs[0])
			}
			properties, ok := run["properties"].(map[string]any)
			analysis, analysisOK := properties["analysis"].(map[string]any)
			if !ok || !analysisOK || analysis["incompleteSources"] != true {
				t.Fatalf("SARIF analysis metadata=%#v", run["properties"])
			}
		})
	}
}

func TestRunRuleQueries(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{testListRulesFlag}, &stdout, &stderr); code != 0 ||
		!bytes.Contains(stdout.Bytes(), []byte("ERA200\twarn\tproduction")) {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{testFormatFlag, "json", testExplainFlag, "era200"}, &stdout, &stderr); code != 0 {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
	var rule analyzer.RuleSpec
	if err := json.Unmarshal(stdout.Bytes(), &rule); err != nil || rule.Code != "ERA200" {
		t.Fatalf("%v %q", err, stdout.String())
	}
	if code := run([]string{testExplainFlag, "ERA999"}, &bytes.Buffer{}, &stderr); code != 2 {
		t.Fatalf("unknown rule code=%d", code)
	}
}

func TestRuleOutputFormatsAndFailures(t *testing.T) {
	for _, test := range []struct {
		format, code string
		list         bool
		contains     string
	}{
		{"json", "", true, `"code":"ERA000"`},
		{"text", "ERA200", false, "Reference:"},
	} {
		var stdout, stderr bytes.Buffer
		if code := writeRuleOutput(&stdout, &stderr, test.format, test.list, test.code); code != 0 ||
			!strings.Contains(stdout.String(), test.contains) {
			t.Fatalf("%+v code=%d stdout=%q stderr=%q", test, code, stdout.String(), stderr.String())
		}
	}
	for _, test := range []struct {
		format, code string
		list         bool
	}{
		{"json", "", true},
		{"text", "", true},
		{"json", "ERA200", false},
		{"text", "ERA200", false},
	} {
		var stderr bytes.Buffer
		if code := writeRuleOutput(errorWriter{}, &stderr, test.format, test.list, test.code); code != 2 ||
			!strings.Contains(stderr.String(), "write output") {
			t.Fatalf("%+v code=%d stderr=%q", test, code, stderr.String())
		}
	}
}

func TestFailLevels(t *testing.T) {
	for _, test := range []struct {
		name   string
		result analyzer.Result
		want   map[string]bool
	}{
		{"empty", analyzer.Result{}, nil},
		{"error", analyzer.Result{Errors: 1}, map[string]bool{"error": true, "warn": true, "info": true}},
		{"warning", analyzer.Result{Warnings: 1}, map[string]bool{"warn": true, "info": true}},
		{"info", analyzer.Result{Infos: 1}, map[string]bool{"info": true}},
	} {
		for _, level := range []string{"none", "error", "warn", "info"} {
			if got := fails(test.result, level); got != test.want[level] {
				t.Errorf("%s at %s = %v, want %v", test.name, level, got, test.want[level])
			}
		}
	}
}

func TestFilterResult(t *testing.T) {
	r := analyzer.Result{
		SchemaVersion: 1, Files: 2, Functions: 3, Errors: 1, Warnings: 1, Infos: 1,
		Diagnostics: []analyzer.Diagnostic{
			{Severity: analyzer.Info, Code: "ERA002"},
			{Severity: analyzer.Error, Code: "ERA100"},
			{Severity: analyzer.Warn, Code: "ERA200"},
		},
	}
	for _, test := range []struct {
		level                   string
		codes                   string
		errors, warnings, infos int
	}{
		{"info", "ERA002 ERA100 ERA200", 1, 1, 1},
		{"warn", "ERA100 ERA200", 1, 1, 0},
		{"error", "ERA100", 1, 0, 0},
		{"none", "", 0, 0, 0},
	} {
		got := filterResult(r, test.level)
		codes := make([]string, len(got.Diagnostics))
		for i, d := range got.Diagnostics {
			codes[i] = d.Code
		}
		if strings.Join(codes, " ") != test.codes || got.Errors != test.errors || got.Warnings != test.warnings || got.Infos != test.infos || got.Files != 2 || got.Functions != 3 {
			t.Fatalf("%s: got codes=%q counts=%d/%d/%d", test.level, strings.Join(codes, " "), got.Errors, got.Warnings, got.Infos)
		}
	}
	if len(r.Diagnostics) != 3 || r.Warnings != 1 || r.Infos != 1 {
		t.Fatal("filter mutated the analysis result")
	}
}

func TestRunPrintLevelDoesNotChangeFailure(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte(testUnreachableFunction), 0644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{testPrintLevelFlag, "error", testFailLevelFlag, "warn", path}, &stdout, &stderr); code != 1 {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
	if strings.Contains(stdout.String(), "ERA200") || !strings.Contains(stdout.String(), "0 warnings") {
		t.Fatalf("stdout=%q", stdout.String())
	}
}

func TestRunPrintLevelStructuredOutput(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte(testUnreachableFunction), 0644); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{testFormatFlag, format, testPrintLevelFlag, "error", path}, &stdout, &stderr); code != 0 {
				t.Fatalf(testCLIErrorFormat, code, stderr.String())
			}
			assertStructuredOutputEmpty(t, format, stdout.Bytes())
		})
	}
}

func assertStructuredOutputEmpty(t *testing.T, format string, data []byte) {
	t.Helper()
	if format == "json" {
		var output struct {
			Warnings    int                   `json:"warnings"`
			Diagnostics []analyzer.Diagnostic `json:"diagnostics"`
		}
		if err := json.Unmarshal(data, &output); err != nil || output.Warnings != 0 || len(output.Diagnostics) != 0 {
			t.Fatalf("err=%v output=%s", err, data)
		}
		return
	}
	var output struct {
		Runs []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &output); err != nil || len(output.Runs) != 1 || len(output.Runs[0].Results) != 0 {
		t.Fatalf("err=%v output=%s", err, data)
	}
}

func TestRunProofOutput(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte(testUnreachableFunction), 0644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{testFormatFlag, "json", "-proofs", path}, &stdout, &stderr); code != 0 {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
	var output struct {
		Diagnostics []analyzer.Diagnostic `json:"diagnostics"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatal(err)
	}
	if len(output.Diagnostics) != 1 || output.Diagnostics[0].Proof == nil ||
		len(output.Diagnostics[0].Proof.References) == 0 {
		t.Fatalf("%s", stdout.Bytes())
	}
}

func TestRunReportsAnalysisFailure(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{filepath.Join(t.TempDir(), "missing.erb")}, &bytes.Buffer{}, &stderr); code != 2 || !bytes.Contains(stderr.Bytes(), []byte("eracheck:")) {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
}

func TestRunReportsOutputFailure(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, testMainFile)
	if err := os.WriteFile(path, []byte("@MAIN\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{testFormatFlag, "json", path}, errorWriter{}, &stderr); code != 2 || !bytes.Contains(stderr.Bytes(), []byte("write output")) {
		t.Fatalf(testCLIErrorFormat, code, stderr.String())
	}
}
