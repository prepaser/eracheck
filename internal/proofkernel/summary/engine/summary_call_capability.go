package engine

import (
	"encoding/hex"
	"slices"
	"sort"
	"strconv"
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const summaryIndexExpressionMarker = "$INDEXEXPR"

// summaryIndexExpressionEncoding is the source-side counterpart of the flow
// binding format. Only literal/name leaves and +, -, * are admitted.
func summaryIndexExpressionEncoding(expr summaryExprRef) (string, map[string]bool, bool) {
	return encodeSummarySourceIndexTree(expr, 0)
}

func encodeSummarySourceIndexTree(expr summaryExprRef, depth int) (string, map[string]bool, bool) {
	if depth > 128 || !expr.valid() {
		return "", nil, false
	}
	node := expr.node()
	switch node.kind {
	case sourceInteger:
		return "i" + strconv.Itoa(node.value) + ";", map[string]bool{}, true
	case sourceIdentifier:
		name, ok := expr.arena.policy.Normalize(policy2.NameVariables, expr.symbol())
		if !ok || name == "" || strings.HasPrefix(name, "$") {
			return "", nil, false
		}
		return "n" + strconv.Itoa(len(name)) + ":" + name + ";", map[string]bool{name: true}, true
	case sourceBinary:
		op := expr.symbol()
		if op != "+" && op != "-" && op != "*" {
			return "", nil, false
		}
		left, facts, ok := encodeSummarySourceIndexTree(expr.child(node.left), depth+1)
		if !ok {
			return "", nil, false
		}
		right, rightFacts, ok := encodeSummarySourceIndexTree(expr.child(node.right), depth+1)
		if !ok {
			return "", nil, false
		}
		for name := range rightFacts {
			facts[name] = true
		}
		return "b" + strconv.Itoa(len(op)) + ":" + op + ";(" + left + "," + right + ")", facts, true
	default:
		return "", nil, false
	}
}

func encodeSummaryIndexExpression(canonical string) string {
	return hex.EncodeToString([]byte(canonical))
}

// SummaryCallDependencies derives actual dependencies from source, not from
// the analyzer's flattened dependency string or expression nodes.
func SummaryCallDependencies(source string, capability *SummaryCapability, revision source2.Revision) ([]string, bool) {
	return summaryCallDependencies(source, capability, revision, nil, false)
}

type SummaryCallCapability struct {
	Capability *SummaryCapability
	Revision   source2.Revision
	Debug      bool
}

func (c SummaryCallCapability) validRevision() bool {
	return c.Capability != nil && c.Capability.ValidForRevision(c.Revision) && c.Capability.Debug() == c.Debug
}

func (c SummaryCallCapability) ValidRevision() bool { return c.validRevision() }

func (c SummaryCallCapability) ValidForProfile(profile value2.EngineProfile) bool {
	return c.validRevision() && c.Capability.Profile() == profile
}

// CertifiesNormalCompletion binds completion to the authenticated callee
// revision carried by this call capability.
func (c SummaryCallCapability) CertifiesNormalCompletion(name string) bool {
	return c.validRevision() && c.Capability.CertifiesNormalCompletion(name)
}

func (c SummaryCallCapability) certifiesNormalCompletionFor(name string, actuals []value2.Value) bool {
	return c.validRevision() &&
		c.Capability.certifiesNormalCompletionFor(name, actuals)
}

func (c SummaryCallCapability) HasBranchReturn() bool {
	return c.validRevision() && c.Capability.branchReturn.Name() != ""
}

func (c SummaryCallCapability) HasRefParameters() bool {
	return c.validRevision() && slices.Contains(c.Capability.state.refParameters, true)
}

func (c SummaryCallCapability) ReadOnlyRefParameter(index int) bool {
	return c.validRevision() && (summaryReadOnlyRef(c.Capability.state, index) || c.BranchReturnRefIndex() == index && index >= 0)
}

func (c SummaryCallCapability) RefActualFacts(source string, parameter int) ([]string, bool) {
	if !c.ReadOnlyRefParameter(parameter) {
		return nil, false
	}
	facts := map[string]bool{}
	ok := withSourceExpressionNamePolicy(source, c.Capability.policy, c.Capability.syntax, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceCall && c.Capability.policy.Equal(policy2.NameFunctions, expression.symbol(), c.Capability.name) &&
			parameter < int(expression.node().count) && summaryReadOnlyRefFacts(expression, c.Capability, parameter, facts)
	})
	if !ok {
		return nil, false
	}
	names := make([]string, 0, len(facts))
	for name := range facts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, true
}

func SummaryCallDependenciesWithCapabilityRevisions(source string, capability *SummaryCapability, revision source2.Revision, capabilities map[string]SummaryCallCapability) ([]string, bool) {
	return summaryCallDependencies(source, capability, revision, capabilities, true)
}

func summaryCallDependencies(source string, capability *SummaryCapability, revision source2.Revision, capabilities map[string]SummaryCallCapability, allowDynamicIndex bool) ([]string, bool) {
	if capability == nil || !capability.ValidForRevision(revision) || !capability.CertifiesSummaryExpression(capability.name) {
		return nil, false
	}
	command, operand := sourceCommandWithPolicy(source, capability.syntax)
	switch command {
	case "IF", "ELSEIF", "SIF", "WHILE", "UNTIL":
	default:
		return nil, false
	}
	facts := map[string]bool{}
	found := false
	var walk func(summaryExprRef) bool
	walk = func(expr summaryExprRef) bool {
		node := expr.node()
		if node.kind == sourceCall && capability.policy.Equal(policy2.NameFunctions, expr.symbol(), capability.name) {
			if !summaryCallArity(node.count, capability.state, capability.syntax) {
				return false
			}
			found = true
			for i := 0; i < int(node.count); i++ {
				actual := map[string]bool{}
				if i < len(capability.state.refParameters) && capability.state.refParameters[i] {
					if !summaryReadOnlyRefFacts(expr, capability, i, actual) {
						return false
					}
				} else if !summaryActualSourceFactsWithOptions(expr.arg(i), actual, capabilities, map[string]bool{}, allowDynamicIndex) {
					return false
				}
				if capability.CertifiesFormalDependency(i) {
					for fact := range actual {
						facts[fact] = true
					}
				}
			}
			return true
		}
		for _, child := range runtimeSelectorBindingChildren(expr) {
			if child.node().kind == sourceCall && !capability.policy.Equal(policy2.NameFunctions, child.symbol(), capability.name) {
				if !summaryPureNestedCallFactsWithOptions(child, capabilities, facts, map[string]bool{}, allowDynamicIndex) {
					return false
				}
				continue
			}
			if !walk(child) {
				return false
			}
		}
		return true
	}
	if !withSourceExpressionNamePolicy(operand, capability.policy, capability.syntax, walk) || !found {
		return nil, false
	}
	out := make([]string, 0, len(facts))
	for fact := range facts {
		out = append(out, fact)
	}
	sort.Strings(out)
	return out, true
}

func summaryReadOnlyRefFacts(call summaryExprRef, capability *SummaryCapability, parameter int, facts map[string]bool) bool {
	if !call.valid() || call.node().kind != sourceCall || parameter < 0 || parameter >= int(call.node().count) ||
		!summaryReadOnlyRef(capability.state, parameter) {
		return false
	}
	if !capability.CertifiesFormalDependency(parameter) {
		return true
	}
	formal, _, _ := strings.Cut(capability.state.parameterTargets[parameter], ":")
	formal, formalOK := capability.policy.Normalize(policy2.NameVariables, formal)
	if !formalOK {
		return false
	}
	actual := call.arg(parameter)
	if actual.node().kind != sourceIdentifier {
		return false
	}
	base, baseOK := capability.policy.Normalize(policy2.NameVariables, actual.symbol())
	if !baseOK {
		return false
	}
	var visit func(summaryExprRef) bool
	visit = func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind == sourceCall {
			return false
		}
		if (node.kind == sourceArray || node.kind == sourceIdentifier) && capability.policy.Equal(policy2.NameVariables, expression.symbol(), formal) {
			suffix, coordinates, ok := summaryReadOnlyRefSuffix(expression, call, capability, parameter)
			if !ok {
				return false
			}
			for fact := range coordinates {
				facts[fact] = true
			}
			facts[runtimeFactArrayPrefix+base+suffix] = true
			return true
		}
		for _, child := range runtimeSelectorBindingChildren(expression) {
			if !visit(child) {
				return false
			}
		}
		return true
	}
	return withSourceExpressionNamePolicy(capability.expression, capability.policy, capability.syntax, visit)
}

func summaryReadOnlyRefSuffix(expression, call summaryExprRef, capability *SummaryCapability, parameter int) (string, map[string]bool, bool) {
	node := expression.node()
	dimensions := capability.state.refDimensions[parameter]
	if node.kind == sourceIdentifier {
		return ":0", nil, len(dimensions) == 1
	}
	if node.kind != sourceArray || node.count == 0 || int(node.count) != len(dimensions) || node.count > 2 {
		return "", nil, false
	}
	var suffix strings.Builder
	coordinates := map[string]bool{}
	for index := range int(node.count) {
		coordinate := expression.arg(index)
		value := coordinate.node()
		var coordinateValue int
		switch value.kind {
		case sourceInteger:
			coordinateValue = value.value
		case sourceIdentifier, sourceArray, sourceBinary:
			formalIndex, offset, valid := summaryRefIndexFormalOffset(coordinate, capability.state.parameterTargets, capability.state.refParameters, capability.state.namePolicy)
			if !valid || !summaryRefIndexCallAllowed(capability.state, call, capability.syntax) {
				return "", nil, false
			}
			actual := call.arg(formalIndex).node()
			if actual.kind == sourceInteger {
				if actual.value < 0 {
					return "", nil, false
				}
				coordinateValue, valid = checkedAdd(actual.value, offset)
				if !valid || coordinateValue < 0 {
					return "", nil, false
				}
			} else {
				encoded, leaves, ok := summaryRefIndexActualEncoding(call.arg(formalIndex))
				if !ok {
					return "", nil, false
				}
				for leaf := range leaves {
					coordinates[leaf] = true
				}
				if offset != 0 {
					encoded = summaryIndexExpressionWithOffset(encoded, offset)
				}
				suffix.WriteByte(':')
				suffix.WriteString(summaryIndexExpressionMarker)
				suffix.WriteByte(':')
				suffix.WriteString(encodeSummaryIndexExpression(encoded))
				continue
			}
		default:
			return "", nil, false
		}
		if coordinateValue < 0 {
			return "", nil, false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(coordinateValue))
	}
	return suffix.String(), coordinates, true
}

func summaryIndexExpressionWithOffset(canonical string, offset int) string {
	return "b1:+;(" + canonical + ",i" + strconv.Itoa(offset) + ";)"
}

func summaryCallArity(count uint16, state summaryState, syntaxes ...policy2.SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	provided := int(count)
	total := len(state.parameters)
	if provided > total {
		return false
	}
	for i := provided; i < total; i++ {
		if i >= len(state.parameterOptional) || !state.parameterOptional[i] {
			return false
		}
		if i < len(state.refParameters) && state.refParameters[i] {
			return false
		}
		if i >= len(state.parameterDefaults) || state.parameterDefaults[i] == "" {
			return false
		}
		if !withSourceExpressionNamePolicy(state.parameterDefaults[i], state.namePolicy, syntax, func(expr summaryExprRef) bool {
			_, ok := evalCompactSourceConstant(expr)
			return ok
		}) {
			return false
		}
	}
	return true
}

func SummaryCallArity(capability *SummaryCapability, count uint16, syntaxes ...policy2.SyntaxPolicy) bool {
	return capability != nil && capability.Valid() && summaryCallArity(count, capability.state, syntaxes...)
}

func summaryPureNestedCallFactsWithOptions(expr summaryExprRef, capabilities map[string]SummaryCallCapability, facts map[string]bool, stack map[string]bool, allowDynamicIndex bool) bool {
	if expr.node().kind != sourceCall {
		return summaryActualSourceFactsWithOptions(expr, facts, capabilities, stack, allowDynamicIndex)
	}
	name, nameOK := expr.arena.policy.Normalize(policy2.NameFunctions, expr.symbol())
	if !nameOK || name == "" {
		return false
	}
	bundle, ok := capabilities[name]
	capability := bundle.Capability
	if !ok || !bundle.validRevision() || capability.name != name || capability.policyRevision != expr.arena.policy.Revision() || !capability.CertifiesPureCall() || !capability.CertifiesDependencies() || stack[name] {
		return false
	}
	if !summaryCallArity(expr.node().count, capability.state, capability.syntax) {
		return false
	}
	stack[name] = true
	defer delete(stack, name)
	for _, fact := range capability.state.globalDependencies {
		facts[fact] = true
	}
	for _, fact := range capability.state.globalElementDependencies {
		facts[fact] = true
	}
	for i := 0; i < int(expr.node().count); i++ {
		actual := map[string]bool{}
		if !summaryPureNestedCallFactsWithOptions(expr.arg(i), capabilities, actual, stack, allowDynamicIndex) {
			return false
		}
		if capability.CertifiesFormalDependency(i) {
			for fact := range actual {
				facts[fact] = true
			}
		}
	}
	return true
}

func summaryActualSourceFactsWithOptions(expr summaryExprRef, facts map[string]bool, capabilities map[string]SummaryCallCapability, stack map[string]bool, allowDynamicIndex bool) bool {
	node := expr.node()
	switch node.kind {
	case sourceInteger, sourceString:
		return true
	case sourceIdentifier:
		name, ok := expr.arena.policy.Normalize(policy2.NameVariables, expr.symbol())
		if !ok || name == "" || strings.HasPrefix(name, "$") {
			return false
		}
		facts[name] = true
		return true
	case sourceArray:
		base, ok := expr.arena.policy.Normalize(policy2.NameVariables, expr.symbol())
		if !ok || base == "" {
			return false
		}
		name := runtimeFactArrayPrefix + base
		for i := 0; i < int(node.count); i++ {
			value, ok := evalCompactSourceConstant(expr.arg(i))
			if ok && value.Constant() && value.Min >= 0 {
				name += ":" + strconv.Itoa(value.Min)
				continue
			}
			if allowDynamicIndex && expr.arg(i).node().kind == sourceBinary {
				canonical, leaves, encoded := summaryIndexExpressionEncoding(expr.arg(i))
				if encoded && len(leaves) > 0 {
					name += ":" + summaryIndexExpressionMarker + ":" + encodeSummaryIndexExpression(canonical)
					for leaf := range leaves {
						facts[leaf] = true
					}
					continue
				}
			}
			if !allowDynamicIndex || expr.arg(i).node().kind != sourceIdentifier {
				return false
			}
			indexName, indexOK := expr.arena.policy.Normalize(policy2.NameVariables, expr.arg(i).symbol())
			if !indexOK || indexName == "" {
				return false
			}
			name += ":$INDEX:" + indexName
			facts[indexName] = true
		}
		if strings.Contains(name, ":$INDEX:") || strings.Contains(name, ":"+summaryIndexExpressionMarker+":") {
			facts[name] = true
			return true
		}
		if canonicalRuntimeFactLineage(name) == "" {
			return false
		}
		facts[name] = true
		return true
	case sourceUnary, sourceBinary, sourceConditional:
		for _, child := range runtimeSelectorBindingChildren(expr) {
			if !summaryActualSourceFactsWithOptions(child, facts, capabilities, stack, allowDynamicIndex) {
				return false
			}
		}
		return true
	case sourceCall:
		return summaryPureNestedCallFactsWithOptions(expr, capabilities, facts, stack, allowDynamicIndex)
	default:
		return false
	}
}
