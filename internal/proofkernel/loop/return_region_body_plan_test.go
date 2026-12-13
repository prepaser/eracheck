package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestReturnRegionBodyPlanAcceptsCompletePairedBranches(t *testing.T) {
	for _, body := range [][]string{
		{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "USER_COUNT = 1", "ELSE", "USER_COUNT = 2", "ENDIF"},
		{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "USER_COUNT = 1", "ELSEIF USER_FLAG", "USER_COUNT = 2", "ELSE", "USER_COUNT = 3", "ENDIF"},
		{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF USER_FLAG", "USER_COUNT = 1", "ELSE", "USER_COUNT = 2", "ENDIF", "ENDIF"},
	} {
		scope, claim := returnRegionBodyPlanFixture(t, body, true)
		if !returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES") {
			t.Fatalf("body was not certified: %v", body)
		}
	}
}

func TestReturnRegionBodyPlanUsesOnlyKnownSelectedBranch(t *testing.T) {
	cases := []struct {
		name string
		body []string
		want bool
	}{
		{
			name: "selected true",
			body: []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF 1", "USER_COUNT = 1", "ELSE", "BREAK", "ENDIF", "ENDIF"},
			want: true,
		},
		{
			name: "selected false",
			body: []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF 0", "BREAK", "ELSE", "USER_COUNT = 1", "ENDIF", "ENDIF"},
			want: true,
		},
		{
			name: "unknown complete",
			body: []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF USER_UNKNOWN_FLAG", "USER_COUNT = 1", "ELSE", "USER_COUNT = 2", "ENDIF", "ENDIF"},
			want: true,
		},
		{
			name: "unknown requires both",
			body: []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF USER_FLAG", "USER_COUNT = 1", "ELSE", "BREAK", "ENDIF", "ENDIF"},
			want: false,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			scope, claim := returnRegionBodyPlanFixture(t, test.body, true)
			got := returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES")
			if got != test.want {
				t.Fatalf("body certified=%v want=%v: %v", got, test.want, test.body)
			}
		})
	}
}

func TestReturnRegionBodyPlanRejectsUnsafeOrMalformedPaths(t *testing.T) {
	for _, test := range []struct {
		body  []string
		bound bool
	}{
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "FOR I, 0, 1", "NEXT", "ENDIF"}, true},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "TRY", "ENDIF"}, false},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "CALL OTHER", "ENDIF"}, true},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "GOTO LABEL", "ENDIF"}, true},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF USER_FLAG", "USER_COUNT = OTHER_VALUE()", "ELSE", "USER_COUNT = 1", "ENDIF", "ENDIF"}, true},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "USER_COUNT = 1"}, false},
		{[]string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "USER_COUNT = 1", "ELSE"}, false},
	} {
		scope, claim := returnRegionBodyPlanFixture(t, test.body, false)
		if got := scope.source != nil; got != test.bound {
			t.Fatalf("body source bound=%v, want %v: %v", got, test.bound, test.body)
		}
		if test.bound && returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES") {
			t.Fatalf("unsafe body was certified: %v", test.body)
		}
	}
}

func TestReturnRegionLateRiskBodyRejectsPartialAndMalformedBranches(t *testing.T) {
	for _, body := range [][]string{
		{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "USER_COUNT = 1", "ELSE", "BREAK", "ENDIF"},
		{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF 1 / 0", "USER_COUNT = 1", "ELSE", "USER_COUNT = 2", "ENDIF", "ENDIF"},
	} {
		scope, claim := returnRegionBodyPlanFixture(t, body, true)
		if returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES") {
			t.Fatalf("unsafe branch plan was accepted: %v", body)
		}
	}
}

func TestReturnRegionLateRiskBodyBoundsNesting(t *testing.T) {
	body := []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`}
	for i := 0; i < 300; i++ {
		body = append(body, "IF USER_FLAG", "USER_COUNT = 1")
	}
	for i := 0; i < 300; i++ {
		body = append(body, "ENDIF")
	}
	body = append(body, "ENDIF")
	scope, claim := returnRegionBodyPlanFixture(t, body, true)
	if returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES") {
		t.Fatal("deep malformed body was accepted")
	}
}

func TestReturnRegionSourceAuthenticatedSingleIFIndex(t *testing.T) {
	w := regionForFixture([]string{`IF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++", "ENDIF"}, "32")
	if status, failure := AssessReturnRegionFor(w); status != RangeAccessSafe {
		t.Fatalf("single IF source proof status=%v failure=%+v", status, failure)
	}
}

func returnRegionBodyPlanFixture(t *testing.T, body []string, mustBind bool) (Scope, RangeWitness) {
	t.Helper()
	texts := append([]string{"@MAIN", "#DIM USER_COUNT", "#DIM USER_FLAG", "#DIM USER_UNKNOWN_FLAG", "#DIM VALUES,3", "FOR LOCAL,1,3"}, body...)
	texts = append(texts, "NEXT", "$LABEL", "RETURN", "@OTHER", "RETURN", "@OTHER_VALUE", "#FUNCTION", "RETURNF 1", "@ITEM_LABEL(ARG)", "#FUNCTIONS", `RETURNF "x"`)
	lines := make([]source.Line, len(texts))
	for index, text := range texts {
		lines[index] = source.Line{ID: uint64(index + 1), Text: text, Active: true}
	}
	source := CompileSource("MAIN.ERB", lines)
	scope, ok := source.Bind(source.Digest(), 6, 7)
	if !ok {
		if !mustBind {
			return Scope{}, RangeWitness{Body: body}
		}
		t.Fatal("failed to bind source loop")
	}
	claim, ok := scope.rangeWitness(RangeWitness{})
	if !ok {
		t.Fatal("failed to build source body")
	}
	return scope, claim
}

func TestReturnRegionLateRiskBodyAcceptsSingleIFGuardOnly(t *testing.T) {
	for _, test := range []struct {
		name string
		body []string
		want bool
	}{
		{"single block", []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "COUNT = 1", "ENDIF"}, true},
		{"else branch", []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "COUNT = 1", "ELSE", "ENDIF"}, true},
		{"nested block", []string{`IF ITEM_LABEL(LOCAL) != "" && VALUES:(LOCAL)`, "IF FLAG", "ENDIF", "ENDIF"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := append([]string{"@MAIN", "#DIM COUNT", "FOR LOCAL,1,3"}, test.body...)
			texts = append(texts, "NEXT", "@OTHER", "RETURN")
			lines := make([]source.Line, len(texts))
			for i, text := range texts {
				lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
			}
			source := CompileSource("MAIN.ERB", lines)
			scope, ok := source.Bind(source.Digest(), 3, 4)
			if !ok {
				t.Fatal("failed to bind source loop")
			}
			claim, ok := scope.rangeWitness(RangeWitness{})
			if !ok {
				t.Fatal("failed to build source body")
			}
			if got := returnRegionLateRiskBody(scope, claim.Body, "LOCAL", "VALUES"); got != test.want {
				t.Fatalf("late-risk body = %v, want %v: %+v", got, test.want, claim.Body)
			}
		})
	}
}
