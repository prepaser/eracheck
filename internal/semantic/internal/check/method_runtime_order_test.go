package check

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestMethodPathsDistinguishParentComponents(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{"foo../bar.txt", false},
		{"foo/bar.txt", false},
		{"../bar.txt", true},
		{"foo/../bar.txt", true},
		{"foo/..", true},
		{"/absolute", true},
		{"C:/absolute", true},
	} {
		if got := invalidMethodPath(test.path); got != test.want {
			t.Errorf("invalidMethodPath(%q) = %v, want %v", test.path, got, test.want)
		}
	}
}

func TestExtremaArrayRangeIncludesStartingElement(t *testing.T) {
	for _, test := range []struct {
		name        string
		start, end  int
		wantFailure bool
	}{
		{"MAXARRAY", 3, 3, true},
		{"MINARRAY", 3, 3, true},
		{"MAXARRAY", 2, 2, false},
		{"SUMARRAY", 3, 3, false},
		{"SUMARRAY", 4, 4, true},
	} {
		a := &Checker{validationPhase: contracts.ValidationParse}
		ref := model.ExpressionReference{Target: test.name}
		a.checkKnownArrayRange(ref, arrayRangeCheck{limit: 3, startIndex: 1, endIndex: 2,
			start: test.start, startKnown: true, end: test.end, endKnown: true, endProvided: true})
		if got := len(a.result.Candidates) != 0; got != test.wantFailure {
			t.Errorf("%s(%d,%d) diagnostic = %v, want %v", test.name, test.start, test.end, got, test.wantFailure)
		}
	}
}

func TestRGBStopsAtFirstInvalidChannel(t *testing.T) {
	a := &Checker{validationPhase: contracts.ValidationExecute}
	ref := integerMethodRef("COLOR_FROMRGB", "1", "256", "256")
	ref.Arguments[0].Integer = 1
	ref.Arguments[1].Integer = 256
	ref.Arguments[2].Integer = 256
	a.checkRGB(ref)
	if len(a.result.RuntimeChecks) != 1 || !strings.Contains(a.result.RuntimeChecks[0].Candidate.Message, "argument 2") {
		t.Fatalf("runtime checks = %#v", a.result.RuntimeChecks)
	}
}
