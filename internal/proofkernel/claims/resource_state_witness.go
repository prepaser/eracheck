package claims

import "github.com/prepaser/eracheck/internal/proofkernel/resource"

func verifierBuiltinName(name string, policy NamePolicy, authority *CFGAuthority) (string, bool) {
	return resource.VerifierBuiltinName(name, policy, authority.FunctionAvailability())
}
