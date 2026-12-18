package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func BenchmarkLongLogicalAnalysis(b *testing.B) {
	source := "@MAIN\n#DIM USER_X\nUSER_X = RAND(2)\nIF " + strings.Repeat("USER_X || ", 511) + "USER_X\nPRINTL body\nENDIF\n"
	root := b.TempDir()
	mustWriteFile(b, filepath.Join(root, testMainFile), []byte(source), 0o600)
	b.ReportAllocs()
	for b.Loop() {
		result, err := AnalyzeWithOptions(root, model.Config{})
		if err != nil {
			b.Fatal(err)
		}
		if result.Errors != 0 {
			b.Fatalf("invalid benchmark fixture: %+v", result.Diagnostics)
		}
	}
}

func BenchmarkDynamicFormTargets(b *testing.B) {
	for _, tc := range []struct{ name, body, tail string }{
		{"missing", "USER_S '= \"LABEL\"\nTRYGOTOFORM %USER_S%\n", ""},
		{"reachable", "IF ARG\nUSER_S '= \"LABEL\"\nTRYGOTOFORM %USER_S%\nENDIF\n", "$LABEL\nRETURN\n"},
		{"indexed", "USER_S:0 '= \"LABEL\"\nTRYGOTOFORM %USER_S:0%\n", "$LABEL\nRETURN\n"},
		{"call", "USER_S '= \"USER_F\"\nCALLFORM %USER_S%\n", "@USER_F\nRETURN\n"},
		{"alias", "USER_S:0 '= \"USER_F\"\nTRYCALLFORM %USER_S%\n", "@USER_F\nRETURN\n"},
	} {
		for _, n := range []int{200, 800} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, n), func(b *testing.B) {
				src := "@MAIN(ARG)\n#DIMS USER_S\n" + strings.Repeat(tc.body, n) + "RETURN\n" + tc.tail
				benchmarkFormTargetSource(b, src)
			})
		}
	}
}

func BenchmarkFormTargetWorkingSet(b *testing.B) {
	for _, width := range []int{32, 33, 384} {
		b.Run(fmt.Sprintf("%d", width), func(b *testing.B) {
			var source strings.Builder
			source.WriteString("@MAIN\n#DIMS USER_S,384\n")
			for i := range 384 {
				fmt.Fprintf(&source, "USER_S:%d '= \"USER_F\"\nCALLFORM %%USER_S:%d%%\n", i%width, i%width)
			}
			source.WriteString("RETURN\n@USER_F\nRETURN\n")
			benchmarkFormTargetSource(b, source.String())
		})
	}
}

func benchmarkFormTargetSource(b *testing.B, src string) Result {
	b.Helper()
	root := b.TempDir()
	mustWriteFile(b, filepath.Join(root, testMainFile), []byte(src), 0o600)
	var result Result
	var err error
	b.ReportAllocs()
	for b.Loop() {
		result, err = AnalyzeWithOptions(root, model.Config{})
		if err != nil {
			b.Fatal(err)
		}
		if result.Errors != 0 {
			b.Fatalf("invalid benchmark fixture: %+v", result.Diagnostics)
		}
	}
	return result
}

func BenchmarkBatchedFormCalls(b *testing.B) {
	for _, tc := range []struct{ name, command, target string }{
		{"CALLFORM", "CALLFORM", "USER_F"},
		{"mixed", "CALLFORM", "USER_F"},
		{"TRYCALLFORM", "TRYCALLFORM", "MISSING"},
		{"TRYCALLFORMF", "TRYCALLFORMF", "MISSING"},
	} {
		for _, n := range []int{64, 256} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, n), func(b *testing.B) {
				var source strings.Builder
				fmt.Fprintf(&source, "@MAIN\n#DIMS USER_S,%d\n", n)
				for i := range n {
					fmt.Fprintf(&source, "USER_S:%d '= %q\n", i, tc.target)
				}
				source.WriteString("PRINTL Ready\n")
				first := strings.Count(source.String(), "\n") + 1
				for i := range n {
					if i == 0 && tc.name == "mixed" {
						source.WriteString("CALLFORM USER_F,2/2\n")
					} else {
						fmt.Fprintf(&source, "%s %%USER_S:%d%%,2/2\n", tc.command, i)
					}
				}
				source.WriteString("RETURN\n@USER_F(ARG)\nRETURN\n")
				result := benchmarkFormTargetSource(b, source.String())
				if tc.target == "MISSING" {
					if len(result.Diagnostics) != n {
						b.Fatalf("got %d diagnostics, want %d", len(result.Diagnostics), n)
					}
					for i, d := range result.Diagnostics {
						if d.Code != "ERA202" || d.Line != first+i {
							b.Fatalf("unexpected missing target: %+v", d)
						}
					}
				}
			})
		}
	}
}
