package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCallReferencesPreserveArgumentSlots(t *testing.T) {
	root := t.TempDir()
	body := "TARGET,," + `@"{VALUE　%　60}",@"%TOSTR(N%2)%",` + "\u00a0,"
	source := "@MAIN\nCALL " + body + "\nCALLFORM " + body + "\nCALL TARGET[1]()\nCALLFORM TARGET[1]()\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("\ufeff"+source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	calls := Analyze(loaded.Project, model.Config{}).Calls
	if len(calls) != 4 {
		t.Fatalf(testCalls, calls)
	}
	for i, call := range calls {
		want := []string{"", `@"{VALUE　%　60}"`, `@"%TOSTR(N%2)%"`, "\u00a0"}
		if i >= 2 {
			want = nil
		}
		if call.ArgumentCount != len(want) || len(call.Arguments) != len(want) {
			t.Fatalf("line %d: arguments = %#v", call.At.Line, call.Arguments)
		}
		for j, arg := range call.Arguments {
			if arg.Source != want[j] {
				t.Fatalf("line %d argument %d = %q, want %q", call.At.Line, j, arg.Source, want[j])
			}
		}
	}
}

func TestFormCallsRejectMissingAndMalformedTargets(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALLFORM (1)\nCALLFORM ,1\nCALLFORM TARGET{}\nRETURNFORM 1\n@TARGET\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	lines := map[int]bool{}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA156" {
			lines[candidate.At.Line] = true
		}
	}
	for _, line := range []int{2, 3, 4} {
		if !lines[line] {
			t.Fatalf("missing FORM target diagnostic on line %d: %#v", line, result.Candidates)
		}
	}
	for _, reference := range result.Forms {
		if reference.At.Line == 4 {
			t.Fatalf("malformed FORM target retained as dynamic reference: %#v", result.Forms)
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.At.Line == 5 && candidate.Code == "ERA156" {
			t.Fatalf("RETURNFORM was treated as a FORM target: %#v", result.Candidates)
		}
	}
}

func TestFormTargetFormattingArguments(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, test := range []struct {
			source, open, close string
			invalid             bool
		}{
			{"SUBSTRING(ARGS,1,)", "%", "%", false},
			{"RESULT,8", "{", "}", false},
			{"RESULT,1+2,LEFT", "{", "}", false},
			{"RESULT,FLAG:0,RIGHT", "{", "}", false},
			{"RESULT,8,INVALID", "{", "}", true},
			{"RESULT,\"BAD\"", "{", "}", true},
			{"\"BAD\",8", "{", "}", true},
			{"RESULT,1+", "{", "}", true},
			{"1+,8", "{", "}", true},
			{"RESULT,1,LEFT,0", "{", "}", true},
			{"\"NAME\",3", "%", "%", false},
			{"1,3", "%", "%", true},
			{"\"NAME\",\"BAD\"", "%", "%", true},
		} {
			t.Run(engine+"/"+test.source, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\nTRYCALLFORM USER_" + test.open + test.source + test.close + "(\"x\")\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				result := Analyze(loaded.Project, model.Config{Engine: engine, World: "closed"})
				found := false
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA156" && candidate.At.Line == 2 {
						found = true
					}
				}
				if found != test.invalid {
					t.Fatalf("ERA156 = %t, want %t: %+v", found, test.invalid, result.Candidates)
				}
			})
		}
	}
}

func TestFormCallsResolveRuntimeFunctionIdentifier(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALLFORM FOO.BAR\nCALLFORM FOO_BAR\n@FOO.BAR\nRETURN\n@FOO_BAR\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	if len(result.Calls) != 1 || !result.Calls[0].TargetDefined {
		t.Fatalf("FORM calls = %#v; candidates = %#v", result.Calls, result.Candidates)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA050" {
			return
		}
	}
	t.Fatalf("invalid runtime function identifier was accepted: %#v", result.Candidates)
}

func TestFormCallsResolveStringConstTarget(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIMS CONST USER_TARGET = \"FOO\"\nCALLFORM %USER_TARGET%\n@FOO\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{World: "closed"})
	if len(result.Calls) != 1 || result.Calls[0].Target != "FOO" {
		t.Fatalf("string CONST FORM calls = %#v; candidates = %#v", result.Calls, result.Candidates)
	}
}

func TestFormCallsPreserveInterpolatedWhitespace(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALLFORM %\"FOO \"%,1\nTRYCALLFORM %\" FOO\"%,1\nCALLFORM %\"FOO\"%\nRETURN\n@FOO\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		result := Analyze(loaded.Project, model.Config{Engine: engine, World: "closed"})
		want := map[int]string{2: "ERA100", 3: "ERA202"}
		for _, candidate := range result.Candidates {
			if want[candidate.At.Line] != candidate.Code {
				t.Fatalf("%s: unexpected candidate %+v", engine, candidate)
			}
			delete(want, candidate.At.Line)
		}
		if len(want) != 0 {
			t.Fatalf("%s: missing candidates %v", engine, want)
		}
	}
}

func TestFormTargetDivisionConstruction(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"CALLFORM", "TRYCALLFORM", "GOTOFORM", "TRYGOTOFORM"} {
			for _, tc := range []struct {
				expression string
				fault      bool
			}{
				{"1 ? 1 # (1/0)", true}, {"1 || ABS(1/0)", true}, {"USER_A ? 1 # (1/0)", true}, {"ARG ? 1 # (1/0)", true},
				{"1 ? ABS(1) # (1/0)", true}, {"ARG || (1/0)", true}, {"1 ? MAX(ARG,1) # (1/0)", true}, {"1 ? ABS(ARG) # (1/0)", true}, {"1 ? ABS(SIGN(USER_A)) # (1/0)", true},
				{"1 ? USER_A+1 # (1/0)", true}, {"1 ? 1 # (ARG/0)", false},
				{"1 ? 1 # (USER_A/0)", false}, {"1 ? 1 # ABS(1/USER_A)", false},
			} {
				t.Run(engine+"/"+command+"/"+tc.expression, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n#DIM USER_A\n" + command + " L{" + tc.expression + "}\nRETURN\n"
					if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
						t.Fatal(err)
					}
					loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					result := Analyze(loaded.Project, model.Config{World: "closed", Engine: engine})
					found := false
					for _, check := range result.RuntimeChecks {
						if check.Candidate.Code == "ERA146" && !check.Suppressed && check.OnConstruction {
							found = true
						}
					}
					if found != tc.fault {
						t.Fatalf("construction fault = %t, checks = %+v", found, result.RuntimeChecks)
					}
					if tc.fault && (len(result.Calls) != 0 || len(result.Jumps) != 0 || len(result.Forms) != 0) {
						t.Fatalf("failed target retained: calls=%+v jumps=%+v forms=%+v", result.Calls, result.Jumps, result.Forms)
					}
				})
			}
		}
	}
}
