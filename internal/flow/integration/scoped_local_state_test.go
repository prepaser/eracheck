package integration

import (
	"path/filepath"
	"testing"
)

func TestQualifiedLocalAliasesCurrentFunction(t *testing.T) {
	source := `@MAIN
LOCAL@MAIN = 0
LOCAL = 1
IF LOCAL@MAIN == 0
PRINTL dead
ENDIF
LOCAL = 0
LOCAL@MAIN = 1
IF LOCAL == 0
PRINTL dead
ENDIF
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 4 || diagnostic.Line == 9) {
			t.Fatalf("qualified local alias retained a stale fact: %+v", result.Diagnostics)
		}
	}
}

func TestQualifiedLocalFactsAreInvalidatedByCallee(t *testing.T) {
	tests := []struct {
		name    string
		local   string
		initial string
		assign  string
		call    string
		header  string
		callee  string
		check   string
	}{
		{name: "local", local: "LOCAL", initial: "0", assign: "=", call: "CALL A", header: "@A", callee: "LOCAL = 1", check: "LOCAL@A == 0"},
		{name: "arg", local: "ARG", initial: "0", assign: "=", call: "CALL A, 1", header: "@A(ARG)", callee: "ARG = 1", check: "ARG@A == 0"},
		{name: "locals", local: "LOCALS", initial: `"old"`, assign: "'=", call: "CALL A", header: "@A", callee: `LOCALS '= "new"`, check: `LOCALS@A == "old"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n" + test.local + "@A " + test.assign + " " + test.initial + "\n" + test.call + "\nIF " + test.check + "\nPRINTL dead\nENDIF\nRETURN\n" + test.header + "\n" + test.callee + "\nRETURN\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
					t.Fatalf("callee-local write retained stale qualified fact: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestQualifiedLocalWriteInHelperInvalidatesCallerFact(t *testing.T) {
	source := `@MAIN
LOCAL = 0
CALL HELPER
IF LOCAL == 0
PRINTL dead
ENDIF
RETURN
@HELPER
LOCAL@MAIN = 1
RETURN
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			t.Fatalf("qualified helper write retained caller fact: %+v", result.Diagnostics)
		}
	}
}

func TestQualifiedLocalSurvivesReadOnlyCallee(t *testing.T) {
	for _, test := range []struct {
		name, set, condition, body string
	}{
		{"scalar", "LOCAL@A = 7", "LOCAL@A != 7", "RETURN"},
		{"read", "LOCAL@A = 7", "LOCAL@A != 7", "RETURN LOCAL"},
		{"string", `LOCALS@A '= "x"`, `LOCALS@A != "x"`, "RETURN"},
		{"unrelated local", "LOCAL@A = 7", "LOCAL@A != 7", `LOCALS '= "x"` + "\nRETURN"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n" + test.set + "\nCALL A\nIF " + test.condition + "\nPRINTL impossible\nENDIF\nRETURN\n@A\n" + test.body + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA200", 4) && !hasDiagnostic(result, "ERA200", 5) {
				t.Fatalf("unmodified qualified local was discarded: %+v", result.Diagnostics)
			}
		})
	}
}

func TestQualifiedLocalIgnoresUnreachableCalleeWrites(t *testing.T) {
	source := `@MAIN
LOCAL@A = 7
CALL A
IF LOCAL@A != 7
PRINTL impossible
ENDIF
RETURN
@A
RETURN
LOCAL@A = 1
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 4) && !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("unreachable scoped-local write discarded a preserved fact: %+v", result.Diagnostics)
	}
}

func TestQualifiedLocalIgnoresUnreachableUnsupportedOperation(t *testing.T) {
	source := `@MAIN
LOCAL@A = 7
CALL A
IF LOCAL@A != 7
PRINTL impossible
ENDIF
RETURN
@A
RETURN
TRYCALLLIST
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 4) && !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("unreachable unsupported operation discarded a preserved fact: %+v", result.Diagnostics)
	}
}
