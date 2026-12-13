package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
)

func TestEvaluatedExpressionLexicalErrorsReachCandidates(t *testing.T) {
	policies := contracts.ExpressionPolicies()
	for _, source := range []string{
		"IF A.B\nENDIF",
		"IF 0b102\nENDIF",
		"PRINTV A.B",
		"PRINTV 0b102",
	} {
		t.Run(source, func(t *testing.T) {
			_, candidates := preprocessFixture("@MAIN\n"+source+"\n", Request{ExpressionPolicies: policies})
			for _, candidate := range candidates {
				if candidate.Code == "ERA159" && candidate.Message == "invalid token in evaluated expression" {
					return
				}
			}
			t.Fatalf("candidates = %#v", candidates)
		})
	}
}

func TestRawAndRuntimeExpressionWordsRemainUnchanged(t *testing.T) {
	policies := contracts.ExpressionPolicies()
	for _, source := range []string{
		"PRINTL A.B",
		"IF LOCAL@OTHER\nENDIF",
		"IF 1p63\nENDIF",
		"IF @\"{ABS(1)}\" == \"1\"\nENDIF",
	} {
		_, candidates := preprocessFixture("@MAIN\n"+source+"\n", Request{ExpressionPolicies: policies})
		for _, candidate := range candidates {
			if candidate.Code == "ERA159" && candidate.Message == "invalid token in evaluated expression" {
				t.Fatalf("%q produced lexical diagnostic: %#v", source, candidate)
			}
		}
	}
}

func TestPrintVAcceptsRawApostropheStringsUntilComma(t *testing.T) {
	policies := contracts.ExpressionPolicies()
	for _, source := range []string{"PRINTV 'a.b'", "PRINTVK 'a.b'", "PRINTSINGLEV 'a.b'"} {
		_, candidates := preprocessFixture("@MAIN\n"+source+"\n", Request{ExpressionPolicies: policies})
		for _, candidate := range candidates {
			if candidate.Code == "ERA159" && candidate.Message == "invalid token in evaluated expression" {
				t.Fatalf("%q produced a raw-string diagnostic: %#v", source, candidate)
			}
		}
	}
	_, candidates := preprocessFixture("@MAIN\nPRINTV 'a,b'\n", Request{ExpressionPolicies: policies})
	if len(candidates) == 0 {
		t.Fatal("PRINTV comma-delimited raw string was accepted")
	}
}

func TestForAndCaseEvaluatedOperandsReachLexicalChecks(t *testing.T) {
	_, candidates := preprocessFixture("@MAIN\nFOR I, 0b102, 1\nNEXT\nSELECTCASE I\nCASE A.B\nENDSELECT\n", Request{})
	var invalid int
	for _, candidate := range candidates {
		if candidate.Code == "ERA159" && candidate.Message == "invalid token in evaluated expression" {
			invalid++
		}
	}
	if invalid != 2 {
		t.Fatalf("candidates = %#v", candidates)
	}
}

func TestAdjacentUnaryOperatorsInEvaluatedOperands(t *testing.T) {
	policies := contracts.ExpressionPolicies()
	for _, test := range []struct {
		source  string
		invalid bool
	}{
		{"PRINTV 1 / -+VALUE", true}, {"IF ! !VALUE\nENDIF", true},
		{"PRINTV 1 + -VALUE", false}, {"IF -(+VALUE)\nENDIF", false}, {"PRINTL -+VALUE", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			_, candidates := preprocessFixture("@MAIN\n"+test.source+"\n", Request{ExpressionPolicies: policies})
			found := false
			for _, candidate := range candidates {
				found = found || candidate.Code == "ERA159" && candidate.Message == "invalid token in evaluated expression"
			}
			if found != test.invalid {
				t.Fatalf("invalid=%v want=%v: %#v", found, test.invalid, candidates)
			}
		})
	}
}

func TestFormattedConditionRejectsInvalidUnarySyntax(t *testing.T) {
	for _, source := range []string{
		`PRINTS @"\@-+USER_X?yes#no\@"`,
		`PRINTFORM \@-+USER_X?yes#no\@`,
	} {
		_, candidates := preprocessFixture("@MAIN\n"+source+"\n", Request{ExpressionPolicies: contracts.ExpressionPolicies()})
		found := false
		for _, candidate := range candidates {
			found = found || candidate.Code == "ERA159"
		}
		if !found {
			t.Fatalf("%q did not report invalid formatted condition: %#v", source, candidates)
		}
	}
}
