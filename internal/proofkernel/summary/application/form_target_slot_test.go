package application

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestFormTargetUsesSelectedCharacterSlot(t *testing.T) {
	facts := []FormFact{
		{Name: "$ARRAY:NAME:0", Value: value.String("ZERO"), Present: true},
		{Name: "$ARRAY:NAME:1", Value: value.String("ONE"), Present: true},
		{Name: "TARGET", Value: value.Constant(1), Present: true},
	}
	for _, test := range []struct {
		source, target string
		want           bool
	}{
		{"%NAME%", "ONE", true}, {"%NAME%", "ZERO", false},
		{"%NAME:0%", "ZERO", true}, {"%NAME:0%", "ONE", false},
		{"%NAME:1%", "ONE", true}, {"%NAME:1%", "ZERO", false},
	} {
		if got := verifyFormTargetFactsInNamespace(policy.NameLabels, test.source, test.target, facts, syntax.NewArena(), policy.DefaultNamePolicy(), value.EngineCommon); got != test.want {
			t.Errorf("%s target %s = %v", test.source, test.target, got)
		}
	}
}
