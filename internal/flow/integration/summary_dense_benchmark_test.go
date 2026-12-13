package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"os"
	"strconv"
	"strings"
	"testing"
)

func BenchmarkDenseSummaryScaling(b *testing.B) {
	for _, functions := range []int{50, 100, 150} {
		b.Run("N="+strconv.Itoa(functions), func(b *testing.B) {
			root := b.TempDir()
			if err := os.WriteFile(root+"/main.erb", []byte(denseSummarySource(functions)), 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			var result flowreport.Result
			for b.Loop() {
				var err error
				result, err = AnalyzeWithOptions(root, model.Config{AnalysisLevel: "medium"})
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(result.Diagnostics)), "diagnostics/op")
		})
	}
}

func denseSummarySource(functions int) string {
	var source strings.Builder
	source.Grow(functions * functions * 8)
	source.WriteString("@MAIN\nIF F0() != 0\nENDIF\nRETURN\n")
	for function := range functions {
		source.WriteString("@F")
		source.WriteString(strconv.Itoa(function))
		source.WriteString("\n#FUNCTION\nRETURNF ")
		if function == 0 {
			source.WriteByte('0')
		} else {
			for callee := range function {
				if callee != 0 {
					source.WriteString(" + ")
				}
				source.WriteString("F")
				source.WriteString(strconv.Itoa(callee))
				source.WriteString("()")
			}
		}
		source.WriteByte('\n')
	}
	return source.String()
}
