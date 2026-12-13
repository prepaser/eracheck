package engine

import (
	"testing"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func strictGateSyntax() policy.SyntaxPolicy {
	return policy.SyntaxPolicy{CommandCaseSensitive: true, Configured: true}
}

func bindGateSyntax(function *SummaryFunction, syntax policy.SyntaxPolicy) {
	function.SyntaxPolicy = syntax
	function.CFG.SyntaxPolicy = syntax
}

func TestLiteralReturnGateRejectsCaseInsensitiveSourceUnderStrictSyntax(t *testing.T) {
	function := literalReturnFunction(0)
	bindGateSyntax(&function, strictGateSyntax())
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"]
	if verified.LiteralReturn.Name() == "" {
		t.Fatal("strict literal gate was not certified")
	}

	function.ReturnDirective = "#function"
	if gate := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"].LiteralReturn; gate.Name() != "" {
		t.Fatal("lowercase function directive was accepted under strict syntax")
	}
	function = literalReturnFunction(0)
	bindGateSyntax(&function, strictGateSyntax())
	function.CFG.Nodes[0].Source = "returnf 0"
	if gate := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"].LiteralReturn; gate.Name() != "" {
		t.Fatal("lowercase return command was accepted under strict syntax")
	}
}

func TestParameterizedAndBranchGatesRejectCaseInsensitiveCommandsUnderStrictSyntax(t *testing.T) {
	functions := parameterizedGateFunctions()
	strict := strictGateSyntax()
	for index := range functions {
		bindGateSyntax(&functions[index], strict)
	}
	if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() == "" {
		t.Fatal("strict parameterized gate was not certified")
	}
	functions[1].CFG.Nodes[0].Source = "returnf PERCENT(ARG) ? ARG # 0"
	if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() != "" {
		t.Fatal("lowercase return command was accepted by parameterized gate")
	}

	branch := branchDefaultFunction("@F(VALUE = 3)", []string{"VALUE"}, []string{
		"IF VALUE", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF",
	})
	bindGateSyntax(&branch, strict)
	if gate := VerifySummaryClaims([]SummaryFunction{branch}, nil)["F"].BranchReturn; gate.Name() == "" {
		t.Fatal("strict branch gate was not certified")
	}
	branch.CFG.Nodes[2].Source = "returnf 1"
	if gate := VerifySummaryClaims([]SummaryFunction{branch}, nil)["F"].BranchReturn; gate.Name() != "" {
		t.Fatal("lowercase branch return command was accepted")
	}
}

func TestGateAndZeroDivisionCallRejectMismatchedSyntaxContext(t *testing.T) {
	literal := certifiedLiteralReturnGate(t, 0)
	condition := gateComparisonCertificate("GATE", 0, 1, "==")
	condition.SyntaxPolicy = strictGateSyntax()
	if _, ok := VerifyLiteralReturnGateCondition(gateEqualsOne, condition, literal); ok {
		t.Fatal("literal gate crossed syntax context")
	}

	parameterized := certifiedParameterizedGate(t)
	parameterizedCondition := parameterizedGateCallCertificate("CHECK")
	parameterizedCondition.SyntaxPolicy = strictGateSyntax()
	if _, ok := VerifyParameterizedGateCondition("CHECK(0)", parameterizedCondition, parameterized); ok {
		t.Fatal("parameterized gate crossed syntax context")
	}

}
