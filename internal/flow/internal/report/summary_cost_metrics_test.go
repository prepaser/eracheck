package report

import (
	"fmt"
	"strings"
	"testing"
)

func TestSummaryCostMetricsBucketAndClassDistribution(t *testing.T) {
	var metrics Metrics
	metrics.RecordSummaryCostFunction(31, false)
	metrics.RecordSummaryCostTransfer(31, false)
	metrics.RecordSummaryCostPostPropagation(31, false)
	metrics.RecordSummaryCostFunction(32, true)
	metrics.RecordSummaryCostTransfer(32, true)
	metrics.RecordSummaryCostPostPropagation(32, true)
	metrics.RecordSummaryCostFunction(255, true)
	metrics.RecordSummaryCostFunction(256, false)
	metrics.RecordSummaryCostTransfer(256, false)
	metrics.RecordSummaryCostPostPropagation(256, false)
	metrics.RecordSummaryCostFunction(-1, false)

	below := metrics.SummaryCost.buckets[summaryCostBelow32][summaryCostCallFree]
	if below.functions != 2 || below.nodes != 31 || below.transfers != 1 || below.postPropagations != 1 {
		t.Fatalf("below-32 counters = %+v", below)
	}
	middle := metrics.SummaryCost.buckets[summaryCost32To255][summaryCostCallBearing]
	if middle.functions != 2 || middle.nodes != 32+255 || middle.transfers != 1 || middle.postPropagations != 1 {
		t.Fatalf("32..255 counters = %+v", middle)
	}
	large := metrics.SummaryCost.buckets[summaryCost256Plus][summaryCostCallFree]
	if large.functions != 1 || large.nodes != 256 || large.transfers != 1 || large.postPropagations != 1 {
		t.Fatalf(">=256 counters = %+v", large)
	}
}

func TestSummaryCostTimingKeepsBoundedTopFunctions(t *testing.T) {
	var disabled Metrics
	disabled.RecordSummaryCostTiming("disabled", summaryCostBelow32, summaryCostCallFree, 1, 2, 3)
	if disabled.SummaryCost.topLen != 0 {
		t.Fatal("disabled timing recorded a function")
	}
	var metrics Metrics
	metrics.EnableSummaryCostTiming()
	metrics.BeginSummaryCostComponent([]string{"BENCH"})
	for index := 0; index < summaryCostTopFunctionLimit+8; index++ {
		metrics.RecordSummaryCostTiming(
			fmt.Sprintf("F%d", index), summaryCost256Plus, summaryCostCallBearing,
			uint64(index+1), uint64(index+2), uint64(index+3),
		)
	}
	metrics.FinishSummaryCostComponent()
	if metrics.SummaryCost.topLen != summaryCostTopFunctionLimit {
		t.Fatalf("top function count = %d, want %d", metrics.SummaryCost.topLen, summaryCostTopFunctionLimit)
	}
	for _, entry := range summaryCostAnalysisMetrics(metrics) {
		if entry.Name == "summary-cost-ge256-callbearing-effects-ns/op" {
			if entry.Value == 0 {
				t.Fatal("timing metric was zero")
			}
			return
		}
	}
	t.Fatal("timing metric was not exported")
}

func TestSummaryCostTimingAccumulatesComponentFunctionBeforeTopSelection(t *testing.T) {
	var metrics Metrics
	metrics.EnableSummaryCostTiming()
	metrics.BeginSummaryCostComponent([]string{"COMP"})
	metrics.RecordSummaryCostTiming("F", summaryCost256Plus, summaryCostCallFree, 2, 2, 1)
	for index := 0; index < summaryCostTopFunctionLimit; index++ {
		metrics.RecordSummaryCostTiming(fmt.Sprintf("G%d", index), summaryCost256Plus, summaryCostCallFree, 3, 3, 3)
	}
	metrics.RecordSummaryCostTiming("F", summaryCost256Plus, summaryCostCallFree, 100, 100, 100)
	metrics.FinishSummaryCostComponent()
	entries := summaryCostAnalysisMetrics(metrics)
	for _, entry := range entries {
		if strings.Contains(entry.Name, "COMP:1#1/F") {
			return
		}
	}
	t.Fatal("cumulative component function was evicted from top metrics")
}

func TestSummaryCostMetricsExposeStableNames(t *testing.T) {
	entries := summaryCostAnalysisMetrics(Metrics{})
	want := int(summaryCostBucketCount)*int(summaryCostClassCount)*7 + 5 + 8
	if len(entries) != want {
		t.Fatalf("summary cost metric count = %d, want %d", len(entries), want)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if seen[entry.Name] {
			t.Fatalf("duplicate summary cost metric: %s", entry.Name)
		}
		seen[entry.Name] = true
		if strings.IndexFunc(entry.Name, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) >= 0 {
			t.Fatalf("metric name contains whitespace: %q", entry.Name)
		}
	}
	for _, name := range []string{
		"summary-cost-lt32-callfree-functions/op",
		"summary-cost-32to255-callbearing-transfers/op",
		"summary-cost-ge256-callfree-post-propagations/op",
		"summary-cost-ge256-callbearing-effects-ns/op",
		"summary-cost-top-total-ns/op",
	} {
		if !seen[name] {
			t.Fatalf("missing summary cost metric: %s", name)
		}
	}
}

func TestSummaryCostTiesKeepStableTopFunctions(t *testing.T) {
	var metrics Metrics
	for index := summaryCostTopFunctionLimit + 7; index >= 0; index-- {
		metrics.AddSummaryCostTop(summaryCostFunctionCost{name: fmt.Sprintf("F%02d", index), totalNanos: 1})
	}
	entries := summaryCostAnalysisMetrics(metrics)
	for index := range summaryCostTopFunctionLimit {
		want := fmt.Sprintf("summary-cost-top-%d-\"F%02d\"-ns/op", index+1, index)
		found := false
		for _, entry := range entries {
			found = found || entry.Name == want
		}
		if !found {
			t.Fatalf("missing stable rank %q", want)
		}
	}
}
