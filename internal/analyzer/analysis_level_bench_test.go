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
	var timer *stagemetrics.Collector
	var counters map[string]uint64
	if stageTiming {
		counters = make(map[string]uint64)
		timer = stagemetrics.NewWithObserver(func(event stagemetrics.Event) {
			if event.Counter != "" {
				counters[event.Counter] += event.Value
			}
		})
	}
	for b.Loop() {
		result, err := analyzeWithStageTimer(root, Options{AnalysisLevel: level}, timer)
		if err != nil {
			b.Fatal(err)
		}
		benchmarkAnalysisResult = result
	}
	b.StopTimer()
	if stageTiming {
		for _, entry := range timer.Snapshot() {
			b.ReportMetric(float64(entry.Duration.Nanoseconds())/float64(b.N), entry.Phase+"-ns/op")
		}
		for name, count := range counters {
			b.ReportMetric(float64(count)/float64(b.N), name+"/op")
		}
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
