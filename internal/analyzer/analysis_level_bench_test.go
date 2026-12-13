package analyzer

import (
	"os"
	"runtime"
	"testing"

	"github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

var benchmarkAnalysisResult Result

func BenchmarkCorpus(b *testing.B) {
	root := os.Getenv("ERACHECK_BENCH_CORPUS")
	if root == "" {
		b.Skip("ERACHECK_BENCH_CORPUS is not set")
	}
	level := os.Getenv("ERACHECK_BENCH_ANALYSIS_LEVEL")
	stageTiming := os.Getenv("ERACHECK_STAGE_TIMINGS") == "1"
	b.ReportAllocs()
	var stageTotals []stagemetrics.Entry
	for b.Loop() {
		var result Result
		var err error
		var stageEntries []stagemetrics.Entry
		if stageTiming {
			result, stageEntries, err = analyzeWithStageTimings(root, Options{AnalysisLevel: level})
		} else {
			result, err = AnalyzeWithOptions(root, Options{AnalysisLevel: level})
		}
		if err != nil {
			b.Fatal(err)
		}
		benchmarkAnalysisResult = result
		if stageTiming {
			for _, entry := range stageEntries {
				for index := range stageTotals {
					if stageTotals[index].Phase == entry.Phase {
						stageTotals[index].Duration += entry.Duration
						entry = stagemetrics.Entry{}
						break
					}
				}
				if entry.Phase != "" {
					stageTotals = append(stageTotals, entry)
				}
			}
		}
	}
	b.StopTimer()
	for _, entry := range stageTotals {
		b.ReportMetric(float64(entry.Duration.Nanoseconds())/float64(b.N), entry.Phase+"-ns/op")
	}
	if stageTiming {
		for _, entry := range flow.AnalysisMetrics(benchmarkAnalysisResult) {
			b.ReportMetric(float64(entry.Value), entry.Name)
		}
	}
	b.ReportMetric(float64(len(benchmarkAnalysisResult.Diagnostics)), "diagnostics/op")
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	b.ReportMetric(float64(memory.HeapAlloc), "post-gc-heap-bytes")
}
