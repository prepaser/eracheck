package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkSummaryREFStages(b *testing.B) {
	root := b.TempDir()
	source := "@MAIN\n#DIM TABLE,2\nTABLE:0=7\nIF F(TABLE,0)!=7\nPRINTL body\nENDIF\n@F(A,ARG)\n#FUNCTION\n#DIM REF A,0\nIF ARG==0\nRETURNF A:0\nELSE\nRETURNF A:1\nENDIF\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		b.Fatal(err)
	}
	for _, timed := range []bool{false, true} {
		name := "plain"
		if timed {
			name = "timed"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var result Result
				var err error
				if timed {
					result, _, err = analyzeWithStageTimings(root, Options{})
				} else {
					result, err = Analyze(root)
				}
				if err != nil {
					b.Fatal(err)
				}
				benchmarkAnalysisResult = result
			}
		})
	}
}
