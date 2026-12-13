package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSelectCaseEffectfulOperandsRemainOnReachablePaths(t *testing.T) {
	for _, test := range []struct {
		name, operand string
		selected      int
		known         bool
		caseReached   bool
	}{
		{"effect-evaluated", "1, ++USER_X", 0, true, true},
		{"first-clause-matches", "1, ++USER_X", 1, true, false},
		{"range-skips-upper", "0 TO ++USER_X", -1, true, false},
		{"lowercase-range-skips-upper", "0 to ++USER_X", -1, true, false},
		{"range-evaluates-upper", "0 TO ++USER_X", 0, true, true},
		{"unknown-selector", "1, ++USER_X", 0, false, true},
		{"builtin-construction", `1, GETNUM(ITEMPRICE,"KEY",++USER_X)`, 1, true, false},
		{"user-method-is-not-folded", "1, CHANGE()", 1, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []Node{
				{Command: "SELECTCASE", Constant: test.selected, ConstantKnown: test.known},
				{Command: "CASE", Operand: test.operand},
				{Command: "PRINTL"},
				{Command: "ENDSELECT"},
				{Command: "RETURN"},
			}
			reachable := Build(nodes, TopologyOptions{
				NamePolicy: policy.DefaultNamePolicy(),
				FunctionAvailability: func(name string) (bool, bool) {
					return name == "CHANGE", true
				},
			}).Reachable(nil)
			if reachable[1] != test.caseReached || !reachable[4] {
				t.Fatalf("reachable = %v", reachable)
			}
		})
	}
}

func TestSelectChecksConstructionOfLaterCaseHeaders(t *testing.T) {
	nodes := []Node{
		{Source: "SELECTCASE 1"},
		{Source: "CASE 1"},
		{Source: "PRINTL first"},
		{Source: `CASE 2, GETNUM(ITEMPRICE,"KEY",++USER_X)`},
		{Source: "PRINTL second"},
		{Source: "ENDSELECT"},
		{Source: "RETURN"},
	}
	mutates, known := SelectConstructionMayMutate(nodes, 0, TopologyOptions{NamePolicy: policy.DefaultNamePolicy()})
	if !known || !mutates {
		t.Fatalf("later CASE construction = %v, known = %v", mutates, known)
	}
}

func TestSelectConstructionChecksNestedAndMalformedBlocks(t *testing.T) {
	nodes := []Node{
		{Source: "SELECTCASE 1"},
		{Source: "CASE 1"},
		{Source: "SELECTCASE 2"},
		{Source: `CASE 2, GETNUM(ITEMPRICE,"KEY",++USER_X)`},
		{Source: "ENDSELECT"},
		{Source: "ENDSELECT"},
	}
	options := TopologyOptions{NamePolicy: policy.DefaultNamePolicy()}
	if mutates, known := SelectConstructionMayMutate(nodes, 0, options); !known || !mutates {
		t.Fatalf("nested CASE construction = %v, known = %v", mutates, known)
	}
	if mutates, known := SelectConstructionMayMutate(nodes[:5], 0, options); known || !mutates {
		t.Fatalf("unterminated SELECT = %v, known = %v", mutates, known)
	}
}

func TestSelectConstructionRequiresSourceMethodAuthority(t *testing.T) {
	nodes := []Node{{Source: "SELECTCASE 1"}, {Source: "CASE 1, CHANGE()"}, {Source: "ENDSELECT"}}
	options := TopologyOptions{NamePolicy: policy.DefaultNamePolicy(), FunctionAvailability: func(string) (bool, bool) { return true, true }}
	if mutates, known := SelectConstructionMayMutate(nodes, 0, options); !known || !mutates {
		t.Fatalf("unverified method construction = %v, known = %v", mutates, known)
	}
	options.SourceMethod = func(name string) (bool, bool) { return name == "CHANGE", true }
	if mutates, known := SelectConstructionMayMutate(nodes, 0, options); !known || mutates {
		t.Fatalf("source-bound method construction = %v, known = %v", mutates, known)
	}
}

func TestSelectConstructionHonorsBuiltinOverrides(t *testing.T) {
	nodes := []Node{{Source: "SELECTCASE 1"}, {Source: "CASE 1, ABS(2)"}, {Source: "ENDSELECT"}}
	options := TopologyOptions{NamePolicy: policy.DefaultNamePolicy(), Available: map[string]bool{}}
	if mutates, known := SelectConstructionMayMutate(nodes, 0, options); !known || !mutates {
		t.Fatalf("unauthenticated ABS construction = %v, known = %v", mutates, known)
	}
	options.Available["ABS"] = true
	if mutates, known := SelectConstructionMayMutate(nodes, 0, options); !known || !mutates {
		t.Fatalf("overridden ABS construction = %v, known = %v", mutates, known)
	}
}
