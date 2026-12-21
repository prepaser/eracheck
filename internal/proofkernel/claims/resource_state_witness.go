package claims

import "github.com/prepaser/eracheck/internal/proofkernel/syntax"

func resourceVerifierContractForPolicy(name string, kind VerifierContractKind, profile EngineProfile, arguments []string, policy NamePolicy, syntax SyntaxPolicy, authority *CFGAuthority) (Contract, bool) {
	canonical, ok := resourceBuiltinName(name, policy, authority)
	if !ok {
		return Contract{}, false
	}
	return resourceVerifierContractForName(canonical, kind, profile, arguments, policy, syntax)
}

func resourceVerifierContractForName(name string, kind VerifierContractKind, profile EngineProfile, arguments []string, policy NamePolicy, syntax SyntaxPolicy) (Contract, bool) {
	types, ok := resourceArgumentTypesWithPolicy(arguments, policy, syntax)
	if !ok {
		return Contract{}, false
	}
	variants := ApplicableVerifierContracts(name, kind, profile, len(arguments), types)
	if len(variants) == 0 && kind == VerifierCommandKind && len(LookupVerifierContracts(name, VerifierCommandKind)) == 0 {
		variants = ApplicableVerifierContracts(name, VerifierMethodKind, profile, len(arguments), types)
	}
	return JoinVerifierContracts(variants)
}

func resourceArgumentTypesWithPolicy(arguments []string, policy NamePolicy, syntaxPolicy SyntaxPolicy) ([]string, bool) {
	types := make([]string, len(arguments))
	for i, source := range arguments {
		ok := withSourceExpressionNamePolicy(source, policy, syntaxPolicy, func(expression syntax.Ref) bool {
			switch expression.Kind() {
			case syntax.Integer:
				types[i] = "integer"
			case syntax.String:
				types[i] = "string"
			case syntax.Identifier, syntax.Array:
				types[i] = "unknown|variable"
			default:
				types[i] = "unknown"
			}
			return true
		})
		if !ok {
			return nil, false
		}
	}
	return types, true
}

func resourceBuiltinName(name string, policy NamePolicy, authority *CFGAuthority) (string, bool) {
	canonical, ok := policy.Normalize(NameFunctions, name)
	if !ok || !builtinNameAvailable(canonical, name, policy, authority) {
		return "", false
	}
	contract, ok := VerifierContracts[canonical]
	if !ok || contract.Transfer != "resource-create" && contract.Transfer != "resource-release" && contract.Transfer != "resource-exist" &&
		(!contract.StateResults.Profiles.EmueraEM && !contract.StateResults.Profiles.Emuera1824) {
		return "", false
	}
	return canonical, true
}

func verifierBuiltinName(name string, policy NamePolicy, authority *CFGAuthority) (string, bool) {
	canonical, ok := policy.Normalize(NameFunctions, name)
	if !ok || !builtinNameAvailable(canonical, name, policy, authority) {
		return "", false
	}
	if _, ok := VerifierContracts[canonical]; !ok {
		return "", false
	}
	return canonical, true
}

func builtinNameAvailable(canonical, source string, policy NamePolicy, authority *CFGAuthority) bool {
	if canonical == "" || !policy.Equal(NameFunctions, source, canonical) {
		return false
	}
	if authority == nil {
		return true
	}
	if authority.PolicyRevision() != policy.Revision() {
		return false
	}
	available, known := authority.Resolve(NameFunctions, source)
	return known && !available
}
