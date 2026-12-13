package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCharacterArrayLineageDoesNotAssumeImplicitTargetIdentity(t *testing.T) {
	for _, test := range []struct {
		name, source string
	}{
		{
			name:   "target reassignment",
			source: "@MAIN\nTARGET = 0\nCFLAG:0 = 2\nTARGET = 1\nIF CFLAG:0 != 2\nPRINTL maybe\nENDIF\n",
		},
		{
			name:   "callee writes target",
			source: "@SET_TARGET\nTARGET = 1\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:0 = 2\nCALL SET_TARGET\nIF CFLAG:0 != 2\nPRINTL maybe\nENDIF\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
			mustWriteFile(t, filepath.Join(dir, "CSV", "Chara.csv"), []byte("NO,1\nCFLAG,0,0\n"), 0o644)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			line := 0
			for index, current := range strings.Split(test.source, "\n") {
				if current == "IF CFLAG:0 != 2" {
					line = index + 1
					break
				}
			}
			if line == 0 || era200Lines(result)[line] {
				t.Fatalf("implicit TARGET identity was certified: line=%d diagnostics=%#v", line, result.Diagnostics)
			}
		})
	}
}

func TestCharacterArrayLineageRejectsCalleeTargetWriteWithValidCharacter(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(
		"@SET_TARGET\nTARGET = 1\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nTARGET = 0\nCFLAG:0 = 2\nCALL SET_TARGET\nIF CFLAG:0 != 2\nPRINTV 1/0\nENDIF\n",
	), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 12) {
		t.Fatalf("callee TARGET write hid reachable division: %#v", result.Diagnostics)
	}
}
