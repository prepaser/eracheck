package integration

import (
	"path/filepath"
	"testing"
)

func TestSummaryCallPreservesUnrelatedGlobalPostState(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_A\n#DIM GLOBAL USER_B\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nCALL F\nIF USER_B != 1\nPRINTV 1 / 0\nENDIF\nRETURN\n@F\nUSER_B = 1\nCALL HELP\nRETURN\n@HELP\nUSER_A = 2\nRETURN\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("unrelated global post-state was discarded: %+v", result.Diagnostics)
	}
}

func TestSummaryCallRestoresRefElementOnGlobalActual(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_G, 2\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nCALL F\nIF USER_G:1 != 7\nPRINTV 1 / 0\nENDIF\nRETURN\n@F\nCALL HELP, USER_G\nRETURN\n@HELP(USER_REF)\n#DIM REF USER_REF, 0\nUSER_REF:1 = 7\nRETURN\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("global REF post-state was not restored: %+v", result.Diagnostics)
	}
}

func TestSummaryCallRestoresRefElementThroughRefFormal(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_G, 2\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nCALL F, USER_G\nIF USER_G:1 != 7\nPRINTV 1 / 0\nENDIF\nRETURN\n@F(USER_FIRST)\n#DIM REF USER_FIRST, 0\nCALL HELP, USER_FIRST\nRETURN\n@HELP(USER_SECOND)\n#DIM REF USER_SECOND, 0\nUSER_SECOND:1 = 7\nRETURN\n"), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("REF alias barrier lost certified post-state: %+v", result.Diagnostics)
	}
}
