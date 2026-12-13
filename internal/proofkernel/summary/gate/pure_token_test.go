package gate

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestParameterizedProgramUsesNamePolicy(t *testing.T) {
	for _, test := range []struct {
		name       string
		policy     policy.NamePolicy
		parameters []string
	}{
		{"exact", policy.NamePolicy{Variables: policy.NameMatchExact, Configured: true}, []string{"ARG", "arg"}},
		{"ordinal", policy.NamePolicy{Variables: policy.NameMatchFold, OrdinalIgnoreCase: true, Configured: true}, []string{"USER_I", "USER_ı"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			program, ok := newParameterizedProgram(ParameterizedInput{
				Name: "F", Policy: test.policy, Parameters: test.parameters,
				Expression: test.parameters[0] + " - " + test.parameters[1],
			})
			if !ok {
				t.Fatal("could not parse helper")
			}
			if program.check(program.root, test.parameters[:1], nil, false) {
				t.Fatal("nonformal name was admitted as a parameter")
			}
			if !program.check(program.root, test.parameters, nil, true) {
				t.Fatal("distinct helper parameters were rejected")
			}
			got, ok := program.evaluate(program.root, test.parameters, []value.Value{value.Constant(0), value.Constant(1)}, nil)
			if !ok || !got.Constant() || got.Min != -1 {
				t.Fatalf("distinct parameters evaluated as %+v, %t", got, ok)
			}
		})
	}
}

func TestPureFunctionTokenRejectsForgedTarget(t *testing.T) {
	root, ok := syntax.Parse(syntax.NewArena(), "ARG", policy.NamePolicy{}, policy.SyntaxPolicy{})
	if !ok {
		t.Fatal("could not parse helper")
	}
	token := PureFunctionToken{name: "PERCENT", evidence: ParameterizedGateHelperEvidence{Target: "PERCENT", Identity: "source", SHA256: strings.Repeat("0", 64)}, program: &parameterizedProgram{name: "PERCENT", root: root}, revision: source.Revision{Identity: "source", SHA256: strings.Repeat("0", 64)}}
	if !token.Valid() {
		t.Fatal("valid helper rejected")
	}
	token.evidence.Target = "OTHER"
	if _, ok := token.CloneForImport(); ok {
		t.Fatal("invalid helper name imported")
	}
}
