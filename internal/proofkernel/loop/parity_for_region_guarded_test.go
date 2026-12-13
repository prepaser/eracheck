package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"testing"
)

func TestGuardedReturnRegionAcceptsNegationAndParenthesizedAccess(t *testing.T) {
	for _, condition := range []string{
		`!(ITEM_LABEL(LOCAL) == "") && ITEM_VALUES:(LOCAL)`,
		`ITEM_LABEL(LOCAL) != "" && (ITEM_VALUES:(LOCAL))`,
		`(ITEM_LABEL(LOCAL) == "item" || ITEM_LABEL(LOCAL) == "other") && ITEM_VALUES:LOCAL`,
		`!(ITEM_LABEL(LOCAL) == "" || ITEM_LABEL(LOCAL) == "other") && ITEM_VALUES:LOCAL`,
		`ITEM_LABEL(LOCAL) <> "" && ITEM_VALUES:LOCAL`,
	} {
		w := regionForFixture([]string{"SIF " + condition, "LOCAL:3++"}, "32")
		w.Guard.Source = condition
		if status, failure := AssessReturnRegionFor(w); status != RangeAccessSafe {
			t.Fatalf("condition %q: status=%v failure=%+v", condition, status, failure)
		}
	}
}

func TestGuardedReturnRegionKeepsLaterRiskUnknown(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "60")
	if status, failure := AssessReturnRegionFor(w); status != RangeAccessUnknown || failure.Reason != "return-region-index-out-of-bounds" {
		t.Fatalf("status=%v failure=%+v", status, failure)
	}
}

func TestGuardedReturnRegionRejectsOrAndExtraCall(t *testing.T) {
	for _, condition := range []string{
		`ITEM_LABEL(LOCAL) != "" || ITEM_VALUES:(LOCAL)`,
		`ITEM_LABEL(LOCAL) != "" && OTHER(LOCAL) && ITEM_VALUES:(LOCAL)`,
	} {
		w := regionForFixture([]string{"SIF " + condition, "LOCAL:3++"}, "32")
		w.Guard.Source = condition
		if status, _ := AssessReturnRegionFor(w); status != RangeAccessUnknown {
			t.Fatalf("condition %q was certified: %v", condition, status)
		}
	}
}

func TestGuardedReturnRegionRejectsSelectedIndexMismatch(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "32")
	w.Range.IndexSource = "LOCAL + 1"
	if status, _ := AssessReturnRegionFor(w); status != RangeAccessUnknown {
		t.Fatalf("mismatched selected index was certified: %v", status)
	}
}

func TestGuardedReturnRegionRejectsReversedGuardAndRefCounter(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_VALUES:(LOCAL) && ITEM_LABEL(LOCAL) != ""`, "LOCAL:3++"}, "32")
	w.Guard.Source = `ITEM_VALUES:(LOCAL) && ITEM_LABEL(LOCAL) != ""`
	if status, _ := AssessReturnRegionFor(w); status != RangeAccessUnknown {
		t.Fatalf("reversed guard was certified: %v", status)
	}
	w = regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "32")
	w.Counter = "OTHER"
	if status, _ := AssessReturnRegionFor(w); status != RangeAccessUnknown {
		t.Fatalf("unbound counter was certified: %v", status)
	}
}

func TestGuardedReturnRegionSuppressesCharacterDataRisk(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL + 60)`, "LOCAL:3++"}, "32")
	w.Range.IndexSource, w.Index.Source = "LOCAL + 60", "LOCAL + 60"
	w.Index.Nodes = append(w.Index.Nodes, expr.ExprNode{Kind: expr.ExprInteger, Value: pkvalue.Constant(60), Provenance: expr.LiteralProvenance}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2})
	w.Index.Root = 3
	w.Guard.Source = `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL + 60)`
	w.Range.Array.Source = "#DIM CHARADATA ITEM_VALUES,60"
	w.Range.Array.Digest = sourceDigest(w.Range.Array.Source)
	if status, _ := AssessReturnRegionFor(w); status != RangeAccessUnknown {
		t.Fatalf("CHARADATA risk was certified: %v", status)
	}
}
