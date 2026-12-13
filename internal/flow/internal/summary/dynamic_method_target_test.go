package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestDynamicMethodLiteralTargetWhitespace(t *testing.T) {
	for _, test := range []struct {
		name, method, target, want string
	}{
		{name: "getmeth-ascii-space", method: "GETMETH", target: `" F "`, want: "GETMETH"},
		{name: "getmeths-fullwidth-space", method: "GETMETHS", target: `"　F　"`, want: "GETMETHS"},
		{name: "getmeth-exact-name", method: "GETMETH", target: `"F"`, want: "F"},
		{name: "getmeths-exact-name", method: "GETMETHS", target: `"F"`, want: "F"},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := pkpolicy.NamePolicy{
				Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold,
				Labels: pkpolicy.NameMatchFold, Configured: true,
			}
			invocation, ok := dynamicMethodInvocation(
				map[string]flowcall.Summary{"F": {}}, test.method, []string{test.target, "0"}, nil, false, false, false, policy,
			)
			if !ok || invocation.Target != test.want {
				t.Fatalf("GETMETH target %q resolved to %q (ok=%v), want %q", test.target, invocation.Target, ok, test.want)
			}
		})
	}
}
