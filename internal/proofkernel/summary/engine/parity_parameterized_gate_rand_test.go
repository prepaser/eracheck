package engine

import "testing"

func TestParameterizedGateRANDRequiresAuditedPositiveLiteral(t *testing.T) {
	for _, source := range []string{"ARG - RAND:0", "ARG - RAND:-1", "ARG - RAND:ARG"} {
		t.Run(source, func(t *testing.T) {
			functions := parameterizedGateFunctions()
			functions[0].CFG.Nodes[0].Source = "RETURNF " + source
			functions[0].ClaimExpression = source
			if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() != "" {
				t.Fatalf("unsafe RAND gate certified for %q", source)
			}
		})
	}
	if gate := certifiedParameterizedGate(t); gate.Name() == "" {
		t.Fatal("positive literal RAND gate was rejected")
	}
}
