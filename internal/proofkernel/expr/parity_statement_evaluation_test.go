package expr

import (
	"testing"
)

func TestStatementEvaluationBinding(t *testing.T) {
	c := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "ARR"}, {Kind: ExprCall, Symbol: "F", Count: 1}},
		Args:  []uint32{1}, Root: 2, Source: "F(ARR)",
	}
	for _, test := range []struct {
		source string
		valid  bool
	}{
		{"IF F(ARR) > 0", true}, {"SIF !(!(F(ARR)))", true},
		{"N = 1 + F(ARR)", true}, {"N:(F(ARR)) = 0", true},
		{"DELCHARA 0, F(ARR)", true}, {"RETURNF 1 ? F(ARR) # 0", true},
		{"N:MUTATE() = F(ARR)", false}, {"DELCHARA MUTATE(), F(ARR)", false},
		{"IF G() && F(ARR)", false}, {"IF 0 && G() && F(ARR)", false},
		{"IF 1 ? F(ARR) # G()", false}, {"IF OTHER(ARR)", false},
		{"PRINTL F(ARR)", false}, {"DEBUGPRINTV F(ARR)", false},
		{"GCLEAR 0, F(ARR)", false}, {"CBGSETBUTTONSPRITE 0, 0, 0, 0, 0, F(ARR)", false},
		{"UNKNOWN F(ARR)", false}, {"IF (", false}, {"N++", false},
		{"DELCHARA F(ARR),", false}, {"", false},
	} {
		c.EvaluationSources = statementEvaluationTestSources{1: test.source}
		witness, ok := BindStatementEvaluation(c, 1)
		if ok != test.valid {
			t.Fatalf("%q: bound=%v, want=%v", test.source, ok, test.valid)
		}
		if ok && (!VerifyStatementEvaluation(c, &witness) || witness.End <= witness.Start) {
			t.Fatalf("invalid bound witness: %+v", witness)
		}
	}
	c.EvaluationSources = statementEvaluationTestSources{1: "IF F(ARR)"}
	witness, ok := BindStatementEvaluation(c, 1)
	if !ok {
		t.Fatal("valid control failed")
	}
	for _, mutation := range []string{"statement", "digest", "operand", "start", "end", "source", "missing-reader"} {
		altered, certificate := witness, c
		switch mutation {
		case "statement":
			altered.Statement++
		case "digest":
			altered.SourceDigest = "forged"
		case "operand":
			altered.Operand++
		case "start":
			altered.Start++
		case "end":
			altered.End++
		case "source":
			certificate.EvaluationSources = statementEvaluationTestSources{1: "IF G() + F(ARR)"}
		case "missing-reader":
			certificate.EvaluationSources = nil
		}
		if VerifyStatementEvaluation(certificate, &altered) {
			t.Fatalf("accepted %s mutation", mutation)
		}
	}
	if VerifyStatementEvaluation(c, nil) {
		t.Fatal("missing statement witness accepted")
	}
}

type statementEvaluationTestSources map[uint32]string

func (s statementEvaluationTestSources) LookupEvaluationSource(id uint32) (string, bool) {
	value, ok := s[id]
	return value, ok
}
