package engine

import (
	"fmt"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

var (
	benchmarkSummarySignatureResult bool
	benchmarkSummaryParameterIndex  int
)

func benchmarkSummarySignatureFunction() SummaryFunction {
	return SummaryFunction{
		Name:          "COMPLEX",
		Header:        "@COMPLEX(ARG, ARGS, VALUE = 3, TEXT = \"fallback\", EXTRA = 9, LIMIT = 12, FLAG = 1, MODE = 2)",
		Parameters:    []string{"ARG", "ARGS", "VALUE", "TEXT", "EXTRA", "LIMIT", "FLAG", "MODE"},
		RefParameters: make([]bool, 8),
		CFG:           graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
	}
}

func BenchmarkVerifySummarySignature(b *testing.B) {
	function := normalizeSummaryParameterMetadata(benchmarkSummarySignatureFunction())
	if !verifySummarySignature(function) {
		b.Fatal("invalid signature fixture")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		benchmarkSummarySignatureResult = verifySummarySignature(function)
	}
}

func BenchmarkNormalizeAndVerifySummarySignature(b *testing.B) {
	function := benchmarkSummarySignatureFunction()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		normalized := normalizeSummaryParameterMetadata(function)
		benchmarkSummarySignatureResult = verifySummarySignature(normalized)
	}
}

func BenchmarkSummaryParameterMetadataReuse(b *testing.B) {
	function := normalizeSummaryParameterMetadata(benchmarkSummarySignatureFunction())
	context := newSummaryVerification([]SummaryFunction{function}, nil)
	b.Run("cached", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			metadata := context.metadata[function.Name]
			benchmarkSummarySignatureResult = metadata.signature
		}
	})
	b.Run("recompute", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			metadata := newSummaryParameterMetadata(function)
			benchmarkSummarySignatureResult = metadata.signature
		}
	})
}

func BenchmarkSummaryParameterIndexCanonicalTargetLookup(b *testing.B) {
	parameters := make([]string, 64)
	for index := range parameters {
		parameters[index] = fmt.Sprintf("ARG:%d", index)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		benchmarkSummaryParameterIndex = summaryParameterIndex(parameters, "ARG:63")
	}
}

func BenchmarkSummarySolverStageCounters(b *testing.B) {
	for _, fullScan := range []bool{false, true} {
		b.Run(fmt.Sprintf("full-scan=%v", fullScan), func(b *testing.B) {
			var last summarySolverMetrics
			b.ReportAllocs()
			for b.Loop() {
				functions := summaryPromotionFixture()
				context := newSummaryVerification(functions, nil)
				context.metrics = new(summarySolverMetrics)
				if fullScan {
					solveSummaryFullScanOracle(context, functions)
				} else {
					context.solve(functions)
				}
				last = *context.metrics
			}
			b.ReportMetric(float64(last.transfers), "transfers/op")
			b.ReportMetric(float64(last.promotions), "promotions/op")
		})
	}
}

func BenchmarkSummaryCapabilityValidation(b *testing.B) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG + 1"}}}, ClaimExpression: "ARG + 1",
		ClaimDependencies: []uint64{1}, ClaimMayReturn: true, ClaimPure: true, RequestCapability: true, ReturnDirective: "#FUNCTION",
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if !capability.Valid() {
		b.Fatal("invalid fixture")
	}
	bundle := SummaryCallCapability{Capability: capability, Revision: capability.SourceRevision()}
	b.ReportAllocs()
	for b.Loop() {
		if !bundle.ValidForProfile(value.EngineCommon) {
			b.Fatal("validation failed")
		}
	}
}
