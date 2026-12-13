package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"strings"
	"testing"
)

func declaredScalarLateRiskFixture(before, after string) ReturnRegionForWitness {
	texts := []string{"@MAIN", "#DIM USER_COUNT", "FOR LOCAL,1,61"}
	if before != "" {
		texts = append(texts, before)
	}
	texts = append(texts, `SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`)
	if after != "" {
		texts = append(texts, strings.Split(after, "\n")...)
	}
	texts = append(texts,
		"NEXT",
		"@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 60",
		`RETURNF "item"`, "CASEELSE", `RETURNF ""`, "ENDSELECT",
	)
	lines := make([]pksource.Line, len(texts))
	for i, text := range texts {
		lines[i] = pksource.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	source := CompileSource("MAIN.ERB", lines)
	access := uint64(4)
	if before != "" {
		access++
	}
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: pkvalue.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	declaration := "#DIM SAVEDATA ITEM_VALUES,60"
	return ReturnRegionForWitness{
		Scope: func() Scope { scope, _ := source.Bind(source.Digest(), 3, access); return scope }(), Counter: "LOCAL", ArrayName: "ITEM_VALUES",
		Index: expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "LOCAL", Value: pkvalue.Interval(1, 60), Provenance: expr.MutableFactProvenance, Present: true, Auth: "for"}}, Root: 1, Facts: factMap{"LOCAL": {Value: pkvalue.Interval(1, 60), Auth: "for"}}},
		Range: RangeWitness{IndexSource: "LOCAL", Counter: "LOCAL", Start: constant(1), End: constant(61), Step: constant(1), Array: pksource.ArrayDeclarationWitness{Source: declaration, File: "ITEM.ERH", Line: 6, Name: "ITEM_VALUES", Size: 60, Dimension: 1, Digest: sourceDigest(declaration)}},
		Guard: ReturnRegionsGuard{Source: `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, Gate: regionGateFromSource(source, "ITEM_LABEL"), Callee: regionGateFromSource(source, "ITEM_LABEL").identity},
	}
}

func TestGuardedReturnRegionCertifiesLateRiskAfterSafePrefix(t *testing.T) {
	w := declaredScalarLateRiskFixture("", "USER_COUNT = 1")
	status, failure := AssessReturnRegionFor(w)
	if status != RangeAccessRisk || failure.Reason != "return-region-late-access-out-of-bounds" {
		t.Fatalf("status=%v failure=%+v", status, failure)
	}
}

func TestGuardedReturnRegionLateRiskAfterTerminalContinue(t *testing.T) {
	w := declaredScalarLateRiskFixture("", "CONTINUE")
	status, failure := AssessReturnRegionFor(w)
	if status != RangeAccessRisk || failure.Reason != "return-region-late-access-out-of-bounds" {
		t.Fatalf("status=%v failure=%+v", status, failure)
	}
	for _, test := range [][2]string{{"CONTINUE", "USER_COUNT=1"}, {"", "CONTINUE 1"}, {"", "BREAK"}} {
		w = declaredScalarLateRiskFixture(test[0], test[1])
		if status, _ := AssessReturnRegionFor(w); status == RangeAccessRisk {
			t.Fatalf("unsafe loop certified: %v", test)
		}
	}
}

func TestGuardedReturnRegionLateRiskAfterBoundedSIF(t *testing.T) {
	for _, test := range []struct {
		body string
		want bool
	}{
		{"USER_COUNT=1\nSIF USER_COUNT\nCONTINUE", true},
		{"USER_COUNT=1\nSIF USER_COUNT\nUSER_COUNT=2", true},
		{"USER_COUNT=1\nSIF UNKNOWN()\nCONTINUE", false},
		{"USER_COUNT=1\nSIF USER_COUNT\n\nCONTINUE", false},
		{"USER_COUNT=1\nSIF USER_COUNT\nBREAK", false},
		{"USER_COUNT=1\nSIF USER_COUNT\nLOCAL=7", false},
		{"USER_COUNT=1\nSIF USER_COUNT\nCONTINUE\nCALL UNKNOWN", false},
	} {
		w := declaredScalarLateRiskFixture("", test.body)
		status, failure := AssessReturnRegionFor(w)
		if got := status == RangeAccessRisk; got != test.want {
			t.Errorf("%q: risk=%v, want %v: %+v", test.body, got, test.want, failure)
		}
	}
}

func TestGuardedReturnRegionRejectsUnsafeConstantUpdate(t *testing.T) {
	for _, fixture := range [][2]string{{"USER_COUNT = (1 / 0 && 0)", ""}, {"", "USER_COUNT = (1 / 0 && 0)"}} {
		w := declaredScalarLateRiskFixture(fixture[0], fixture[1])
		if status, _ := AssessReturnRegionFor(w); status == RangeAccessRisk {
			t.Fatalf("unsafe constant update was certified: before=%q after=%q", fixture[0], fixture[1])
		}
	}
}

func TestGuardedReturnRegionLateRiskRejectsUnsafePrefixAndBody(t *testing.T) {
	baseline := declaredScalarLateRiskFixture("", "USER_COUNT = 1")
	if status, failure := AssessReturnRegionFor(baseline); status != RangeAccessRisk {
		t.Fatalf("baseline risk = %v: %+v", status, failure)
	}
	for _, test := range []struct{ before, after string }{
		{"CALL UNKNOWN", "USER_COUNT = 1"},
		{"", "CALL UNKNOWN"},
		{"", "BREAK"},
		{"", "LOCAL:0++"},
	} {
		w := declaredScalarLateRiskFixture(test.before, test.after)
		if w.Scope.source == nil {
			t.Fatalf("unbound access for %+v", test)
		}
		if status, _ := AssessReturnRegionFor(w); status == RangeAccessRisk {
			t.Fatalf("unsafe late-risk body certified: %+v", test)
		}
	}
}
