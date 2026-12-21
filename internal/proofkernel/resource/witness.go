package resource

import (
	"strconv"
	"strings"

	proofpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// ResourceStateWitness binds one literal resource state transition to its
// source. Family and key are claims: the verifier derives both from the
// generated contract and the independently parsed first argument.
type ResourceStateWitness struct {
	Source          string
	Engine          EngineProfile
	NamePolicy      NamePolicy
	SyntaxPolicy    SyntaxPolicy
	Authority       *source.FunctionAvailability
	Family, Key     string
	Previous, Value Value
}

// VerifyResourceState authenticates the resource operation and literal key,
// then checks the state transition used by the flow engine. Only modeled
// resource contracts can certify a transition.
func VerifyResourceState(witness ResourceStateWitness) bool {
	if witness.Authority != nil && !witness.Authority.SyntaxMatches(witness.SyntaxPolicy) {
		return false
	}
	command, arguments, kind, ok := ParseStateCall(witness.Source, witness.SyntaxPolicy)
	if !ok || len(arguments) == 0 {
		return false
	}
	canonical, ok := resourceBuiltinName(command, witness.NamePolicy, witness.Authority)
	if !ok {
		return false
	}
	contract, ok := resourceVerifierContractForName(canonical, kind, witness.Engine, arguments, witness.NamePolicy, witness.SyntaxPolicy)
	if !ok || contract.Disposition != "modeled" {
		return false
	}
	family, operation, ok := resourceStateContract(contract)
	if !ok || family != witness.Family {
		return false
	}
	resourceKey, ok := WitnessKey(family, arguments[0], witness.NamePolicy, witness.SyntaxPolicy, witness.Engine)
	if !ok || resourceKey != witness.Key || !resourceStateValue(witness.Value) {
		return false
	}
	literalArguments := make([]Value, len(arguments))
	for index, argument := range arguments {
		literalArguments[index], ok = runtimeFactLiteral(argument)
		if !ok {
			return false
		}
	}
	if canonical == "DT_FROMXML" {
		if len(literalArguments) != 3 || literalArguments[1].Kind != StringValue || literalArguments[2].Kind != StringValue ||
			ValidateDataTableFromXML(witness.Key, literalArguments[1].Text, literalArguments[2].Text) != DataTableXMLValid {
			return false
		}
	}
	stateKey := "$STATE:" + strings.ToUpper(family) + ":" + witness.Key
	lookup := func(candidateFamily, candidateKey string) (Value, bool) {
		if candidateFamily != family || candidateKey != stateKey {
			return resourceUnknown(), false
		}
		return witness.Previous, resourceStateValue(witness.Previous)
	}
	if builtinPreconditionRelevant(canonical) && definitelyInvalidBuiltinCallWithState(canonical, literalArguments, witness.Engine, lookup, nil) {
		return false
	}
	switch operation {
	case "resource-create":
		return witness.Value == Constant(1)
	case "resource-release":
		return witness.Value == Constant(0)
	case "resource-exist":
		return resourceStateValue(witness.Previous) && witness.Value == witness.Previous
	default:
		return false
	}
}

// ParseStateCall keeps the source spelling for the later name and authority checks.
func ParseStateCall(input string, policy SyntaxPolicy) (string, []string, VerifierContractKind, bool) {
	input = syntax.TrimSpace(input, policy)
	_, right, _, assignment := syntax.AssignmentParts(input, policy)
	if assignment {
		input = right
	}
	name, body, method := syntax.WholeCall(input, policy)
	kind := VerifierMethodKind
	if !method {
		if assignment {
			return "", nil, kind, false
		}
		kind = VerifierCommandKind
		name, body = sourceCommandWithPolicy(input, policy)
		if name == "" || syntax.TrimSpace(body, policy) == "" {
			return "", nil, kind, false
		}
	}
	if syntax.TrimSpace(body, policy) == "" {
		return name, nil, kind, true
	}
	args, ok := syntax.SplitTopLevel(body)
	if !ok {
		return "", nil, kind, false
	}
	for i := range args {
		args[i] = syntax.TrimSpace(args[i], policy)
		if args[i] == "" {
			return "", nil, kind, false
		}
	}
	return name, args, kind, true
}

func resourceVerifierContractForPolicy(name string, kind VerifierContractKind, profile EngineProfile, arguments []string, policy NamePolicy, syntax SyntaxPolicy, authority *source.FunctionAvailability) (Contract, bool) {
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

func resourceStateContract(contract Contract) (family, operation string, ok bool) {
	switch contract.ResourceFamily {
	case "map", "xml", "datatable", "graphics", "sprite":
	default:
		return "", "", false
	}
	switch contract.Transfer {
	case "resource-create", "resource-exist", "resource-release":
		return contract.ResourceFamily, contract.Transfer, true
	default:
		return "", "", false
	}
}

func WitnessKey(family, source string, policy NamePolicy, syntaxPolicy SyntaxPolicy, profiles ...EngineProfile) (string, bool) {
	profile := EngineCommon
	if len(profiles) != 0 {
		profile = profiles[0]
	}
	resourceKey := ""
	ok := withSourceExpressionNamePolicy(source, policy, syntaxPolicy, func(expression syntax.Ref) bool {
		switch family {
		case "map", "datatable":
			resourceKey = expression.Symbol()
			return expression.Kind() == syntax.String
		case "sprite":
			var exact bool
			resourceKey, exact = proofpolicy.SpriteResourceKey(expression.Symbol(), profile)
			return expression.Kind() == syntax.String && exact
		case "xml":
			var exact bool
			resourceKey, exact = resourceXMLWitnessKey(expression)
			return exact
		case "graphics":
			var exact bool
			resourceKey, exact = resourceIntegerWitnessKey(expression)
			return exact
		default:
			return false
		}
	})
	return resourceKey, ok
}

func resourceBuiltinName(name string, policy NamePolicy, authority *source.FunctionAvailability) (string, bool) {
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

func verifierBuiltinName(name string, policy NamePolicy, authority *source.FunctionAvailability) (string, bool) {
	canonical, ok := policy.Normalize(NameFunctions, name)
	if !ok || !builtinNameAvailable(canonical, name, policy, authority) {
		return "", false
	}
	if _, ok := VerifierContracts[canonical]; !ok {
		return "", false
	}
	return canonical, true
}

func builtinNameAvailable(canonical, source string, policy NamePolicy, authority *source.FunctionAvailability) bool {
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

func resourceXMLWitnessKey(expression syntax.Ref) (string, bool) {
	if expression.Kind() == syntax.String {
		return expression.Symbol(), true
	}
	return resourceIntegerWitnessKey(expression)
}

func exactInteger(ref syntax.Ref) (int, bool) {
	n := ref.Node()
	if n.Kind == syntax.Integer {
		return n.Value, true
	}
	op := ref.Symbol()
	if n.Kind != syntax.Unary || op != "-" && op != "+" {
		return 0, false
	}
	v, ok := exactInteger(ref.Child(n.Left))
	if !ok || op != "-" {
		return v, ok
	}
	if v == -v && v != 0 {
		return 0, false
	}
	return -v, true
}

func resourceIntegerWitnessKey(expression syntax.Ref) (string, bool) {
	value, exact := exactInteger(expression)
	if !exact {
		return "", false
	}
	return strconv.Itoa(value), true
}

func resourceStateValue(value Value) bool {
	return value == Constant(0) || value == Constant(1)
}

func ResourceBuiltinName(name string, names NamePolicy, authority *source.FunctionAvailability) (string, bool) {
	return resourceBuiltinName(name, names, authority)
}

func VerifierBuiltinName(name string, names NamePolicy, authority *source.FunctionAvailability) (string, bool) {
	return verifierBuiltinName(name, names, authority)
}
