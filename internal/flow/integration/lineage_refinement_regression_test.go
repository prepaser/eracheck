package integration

import (
	"path/filepath"
	"testing"
)

func TestRuntimeFactLineageRefinesSourceGuardedScalarEdges(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{
			name:   "sif clamp",
			source: "@MAIN\n#DIM VALUE\nVALUE = -10\nSIF VALUE <= 0\nVALUE = 0\nIF VALUE <= 24\nPRINTL live\nENDIF\n",
			line:   6,
		},
		{
			name:   "guarded goto",
			source: "@MAIN\n#DIM VALUE\nVALUE = 0\nIF VALUE >= 9\nGOTO DONE\nENDIF\nIF VALUE >= 0\nPRINTL live\nENDIF\n$DONE\n",
			line:   7,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !era200Lines(result)[test.line] {
				t.Fatalf("missing refined condition diagnostic at %d: %#v", test.line, result.Diagnostics)
			}
		})
	}
}

func TestLineageRefinementRetainsUnauthenticatedBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
	}{
		{"array clamp", "@MAIN\nFLAG:300 = -10\nSIF FLAG:300 <= 0\nFLAG:300 = 0\nIF FLAG:300 <= 24\nPRINTL body\nENDIF\n", 5},
		{"joined guard", "@MAIN(ARG)\n#DIM VALUE\nIF ARG\nVALUE = 0\nELSE\nVALUE = 9\nENDIF\nIF VALUE >= 9\nGOTO DONE\nENDIF\nSIF VALUE >= 0\nPRINTL body\n$DONE\n", 11},
		{"dynamic formatted source", "@MAIN\n#DIM ADJUSTMENT_VALUE\nADJUSTMENT_VALUE = 950\nSIF DT_CELL_GET(@\"{UNKNOWN()}\", LOCAL, \"severity\", 1) <= 0\nPRINTL effect\nIF ADJUSTMENT_VALUE <= 0\nPRINTL body\nENDIF\n", 6},
		{"character branches", "@MAIN(ARG)\nADDVOIDCHARA\nTARGET = 0\nIF ARG\nCFLAG:TARGET:816 = 1\nELSE\nCFLAG:TARGET:816 = 2\nENDIF\nIF CFLAG:TARGET:816 == 1\nPRINTL first\nELSEIF CFLAG:TARGET:816 == 2\nPRINTL second\nENDIF\n", 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			if era200Lines(result)[test.line] {
				t.Fatalf("uncertified boundary reported: %+v", result.Diagnostics)
			}
		})
	}
}
