package proof

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func verifyFlowKernelExpression(t testing.TB, source string, values abstractEnv, authority *proofSummaryAuthority) {
	t.Helper()
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatalf("flow rejected %q", source)
	}
	var state flowstate.Reader = mapStateView{values: values}
	if authority != nil {
		state = proofSummaryStateView{values: values, authority: *authority}
	}
	want := floweval.EvalAbstractReaderID(arena, id, state)
	kernel := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state))
	if !pkexpr.VerifySourceExpression(source, kernel) {
		t.Fatalf("kernel did not authenticate flow expression %q", source)
	}
	got, ok := pkexpr.Verify(kernel)
	if !ok {
		return
	}
	value := flowcertificate.AbstractValueFromKernel(got)
	if !proofKernelValuesCompatible(value, want) {
		t.Fatalf("%q: kernel=%#v, flow=%#v", source, value, want)
	}
}

func proofKernelValuesCompatible(left, right abstractValue) bool {
	if !left.Tracked() || !right.Tracked() {
		return true
	}
	if left.Kind != right.Kind {
		return false
	}
	if left.Kind == flowvalue.StringValue {
		return left.Text == right.Text
	}
	return left.Min <= right.Max && right.Min <= left.Max
}

func TestFlowKernelExpressionBoundary(t *testing.T) {
	values := abstractEnv{
		"X": constant(3), "Y": constant(2), "FLAG": constant(1), testArrayA0: constant(7),
		flowvalue.AbstractEmueraEMProfileFact: constant(1), "$FUNC:KNOWN": constant(5),
		"$STATE:MAP:present": constant(1),
	}
	for _, source := range []string{
		"1 + 2 * 3", "X ? (Y + 1) # (Y - 1)", "VALUES:0 + X", `"한글" == "한글"`,
		`@""`, `TOSTR(X) + "가"`, "ABS(-X) + KNOWN()", "0 && 1 / 0", "1 || UNKNOWN(1)",
		"FLAG && (X == 3)", "0%0?0%1#0", "0%A?0#0", `MAP_EXIST("present")`,
	} {
		t.Run(source, func(t *testing.T) {
			verifyFlowKernelExpression(t, source, values, testReturnAuthority(t, "KNOWN", nil, "5", constant(5)))
		})
	}
}

func TestFlowKernelExpressionBoundaryRejectsMalformedSource(t *testing.T) {
	for _, source := range []string{"(", "X ? 1", "CALL(", `"unterminated`, "0\x00", "\r0", "\f0"} {
		t.Run(source, func(t *testing.T) {
			arena := flowir.NewExprArena()
			if _, ok := flowir.ParseExprInto(arena, source); ok {
				t.Fatalf("flow accepted malformed source %q", source)
			}
		})
	}
}

func TestFlowKernelExpressionBoundaryRejectsUnsupportedFormattedSource(t *testing.T) {
	source := `@"0"`
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatalf("flow rejected supported formatted source %q", source)
	}
	kernel := flowcertificate.KernelProofCertificate(floweval.BuildProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, mapStateView{}))
	if pkexpr.VerifySourceExpression(source, kernel) {
		t.Fatalf("kernel unexpectedly authenticated unsupported formatted source %q", source)
	}
}

func FuzzFlowKernelExpressionBoundary(f *testing.F) {
	for _, source := range []string{
		"X + 1", "X ? Y # 0", "VALUES:0 + X", `"가" == "가"`, "A>A&&1", "ABS(-X)",
		"0 && 1 / 0", "0%0?0%1#0", "0%A?0#0", "UNKNOWN(1)", "(", "10000000000000000E0",
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 1024 {
			t.Skip()
		}
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			return
		}
		state := floweval.MapStateView{Values: abstractEnv{
			"X": constant(3), "Y": constant(2), "FLAG": constant(1), testArrayA0: constant(7),
			flowvalue.AbstractEmueraEMProfileFact: constant(1),
		}}
		certificate := floweval.BuildProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state)
		kernel := flowcertificate.KernelProofCertificate(certificate)
		if !pkexpr.VerifySourceExpression(source, kernel) {
			return
		}
		want := floweval.EvalAbstractReaderID(arena, id, state)
		if !want.IsConstant() {
			return
		}
		got, ok := pkexpr.Verify(kernel)
		if !ok {
			return
		}
		if !proofKernelValuesCompatible(flowcertificate.AbstractValueFromKernel(got), want) {
			t.Fatalf("%q: kernel=%#v, flow=%#v", source, got, want)
		}
	})
}
