package integration

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strconv"
	"strings"
	"testing"
)

func TestSummaryIndexDecoderRejectsMalformedLengthsAndDepth(t *testing.T) {
	state := floweval.MapStateView{Values: flowvalue.Env{"I": flowvalue.Constant(2)}}
	for _, source := range []string{
		"", "x", "i;", "iX;", "i1", "n", "n1", "n0:;", "n1:I", "n1:Q;", "n1:I;tail",
		"b", "b1", "b1:+", "b1:+;i1;,i2;)", "b1:+;(i1;i2;)", "b1:+;(i1;,i2;",
		"b1:*;(i" + strconv.Itoa(flowir.IntMax()) + ";,i2;)",
		"n" + strconv.Itoa(flowir.IntMax()) + ":I;",
		"b" + strconv.Itoa(flowir.IntMax()) + ":+;(i1;,i2;)",
		"n-1:I;", "b2:++ ;(i1;,i2;)", "b1:/;(i1;,i2;)",
		strings.Repeat("b1:+;(", 130) + "i1;" + strings.Repeat(",i1;)", 130),
	} {
		if _, _, ok := flowcertificate.ResolveSummaryIndexExpression(flowcertificate.EncodeSummaryIndexExpression(source), state); ok {
			t.Fatalf("malformed index encoding accepted: %q", source)
		}
	}
	value, facts, ok := flowcertificate.ResolveSummaryIndexExpression(flowcertificate.EncodeSummaryIndexExpression("b1:*;(n1:I;,i3;)"), state)
	if !ok || value != 6 || len(facts) != 1 || !facts["I"] {
		t.Fatalf("valid compound binding = %d, %v, %v", value, facts, ok)
	}
}

func TestSummaryIndexDecoderPreservesExactNames(t *testing.T) {
	policy := pkpolicy.NamePolicy{Configured: true, Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact}
	state := floweval.MapStateView{Values: flowvalue.Env{"index": flowvalue.Constant(2), "INDEX": flowvalue.Constant(9)}, NamePolicy: policy}
	value, facts, ok := flowcertificate.ResolveSummaryIndexExpression(
		flowcertificate.EncodeSummaryIndexExpression("n5:index;"), state,
	)
	if !ok || value != 2 || !facts["index"] || facts["INDEX"] {
		t.Fatalf("value=%d facts=%v ok=%t", value, facts, ok)
	}
}

func FuzzSummaryIndexDecoder(f *testing.F) {
	for _, source := range []string{"", "i1;", "n1:I;", "n9223372036854775807:I;", "b1:+;(n1:I;,i1;)"} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 8192 {
			return
		}
		state := floweval.MapStateView{Values: flowvalue.Env{"I": flowvalue.Constant(2)}}
		flowcertificate.ResolveSummaryIndexExpression(flowcertificate.EncodeSummaryIndexExpression(source), state)
	})
}
