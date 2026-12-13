package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"testing"
)

func TestSkipDisplayInputCommandsFollowRuntimeAvailability(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
SKIPDISP 1
INPUT 1
INPUTS "default"
ONEINPUT 1
ONEINPUTS "x"
TINPUT 1
TINPUTS "x"
TONEINPUT 1
TONEINPUTS "x"
BINPUT 1
BINPUTS "x"
ONEBINPUT 1
ONEBINPUTS "x"
INPUTMOUSEKEY
INPUTANY
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	for _, test := range []struct {
		engine string
		want   []int
	}{
		{"common", []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}},
		{testEngineEM, []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}},
		{testEngine1824, []int{3, 4, 5, 6, 7, 8, 9, 10}},
	} {
		t.Run(test.engine, func(t *testing.T) {
			r, err := AnalyzeWithOptions(d, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, diagnostic := range r.Diagnostics {
				if diagnostic.Code == "ERA215" {
					got = append(got, diagnostic.Line)
				}
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("ERA215 lines=%v, want %v: %+v", got, test.want, r.Diagnostics)
			}
		})
	}
}
