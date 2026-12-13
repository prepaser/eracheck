package engine

import (
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

// SummaryExpression returns the source expression bound to this capability.
// An empty result means that no return expression was certified.
func (c *SummaryCapability) SummaryExpression() string {
	if c == nil || !c.Valid() {
		return ""
	}
	return c.expression
}

// CertifiesSummaryExpression authenticates a source-bound pure expression
// summary. Callers must still evaluate the expression with their actual
// arguments; this method does not manufacture a return value.
func (c *SummaryCapability) CertifiesSummaryExpression(name string) bool {
	const required = SummaryReturnExpression | SummaryDependencies | SummaryPurity | SummaryMayReturn
	return c != nil && c.Valid() && c.fields&required == required && c.state.mayReturn &&
		c.name == keyWithPolicy(name, c.policy, policy2.NameFunctions) && c.expression != "" && c.state.pure
}

// CertifiesFormalDependency reports whether the source-bound return expression
// depends on a formal parameter. The bitset is copied into the capability only
// when the dependency field was independently certified.
func (c *SummaryCapability) CertifiesFormalDependency(index int) bool {
	if c == nil || !c.Valid() || c.fields&SummaryDependencies == 0 || index < 0 {
		return false
	}
	word, bit := index/64, uint(index%64)
	return word < len(c.state.dependencies) && c.state.dependencies[word]&(uint64(1)<<bit) != 0
}

func (c *SummaryCapability) CertifiesAnyFormalDependency() bool {
	if c == nil || !c.Valid() || c.fields&SummaryDependencies == 0 {
		return false
	}
	for _, word := range c.state.dependencies {
		if word != 0 {
			return true
		}
	}
	return false
}

// CertifiesPureCall reports whether this capability proves the complete
// control, mutation and purity contract required to use the function as a
// nested expression call.
func (c *SummaryCapability) CertifiesPureCall() bool {
	return c != nil && c.Valid() && c.fields&SummaryCallSafetyFields == SummaryCallSafetyFields && c.fields&SummaryPurity != 0 &&
		c.state.pure && c.state.mayReturn && c.state.unknown == 0 && c.state.writes == 0 && len(c.state.mutations) == 0
}

func (c *SummaryCapability) MatchesName(name string) bool {
	return c != nil && c.Valid() && c.name == keyWithPolicy(name, c.policy, policy2.NameFunctions)
}

func (c *SummaryCapability) CertifiesDependencies() bool {
	return c != nil && c.Valid() && c.fields&SummaryDependencies != 0
}

func (c *SummaryCapability) HasCertifiedGlobalDependency() bool {
	return c != nil && c.Valid() && c.fields&SummaryDependencies != 0 && len(c.state.globalDependencies) != 0
}

func (c *SummaryCapability) HasCertifiedGlobalElementDependency() bool {
	return c != nil && c.Valid() && c.fields&SummaryDependencies != 0 && len(c.state.globalElementDependencies) != 0
}

// CertifiesGlobalDependency and CertifiesGlobalElementDependency expose only
// source-derived dependency records. They intentionally do not accept a name
// merely because it is present in the caller's abstract state.
func (c *SummaryCapability) CertifiesGlobalDependency(name string) bool {
	if c == nil || !c.Valid() || c.fields&SummaryDependencies == 0 {
		return false
	}
	name, ok := c.policy.Normalize(policy2.NameVariables, name)
	if !ok {
		return false
	}
	for _, dependency := range c.state.globalDependencies {
		if value, ok := c.policy.Normalize(policy2.NameVariables, dependency); ok && value == name {
			return true
		}
	}
	return false
}

func (c *SummaryCapability) CertifiesGlobalElementDependency(name string) bool {
	if c == nil || !c.Valid() || c.fields&SummaryDependencies == 0 {
		return false
	}
	name, ok := c.policy.Normalize(policy2.NameVariables, name)
	if !ok {
		return false
	}
	for _, dependency := range c.state.globalElementDependencies {
		if value, ok := c.policy.Normalize(policy2.NameVariables, dependency); ok && value == name {
			return true
		}
	}
	return false
}

func (c *SummaryCapability) CertifiesObservedDependency(name string) bool {
	if strings.HasPrefix(name, "$ARRAY:") {
		return c.CertifiesGlobalElementDependency(name)
	}
	return c.CertifiesGlobalDependency(name) || c.CertifiesAnyFormalDependency()
}

// CertifiesLiteralReturn authenticates a dependency-free literal result for
// the named function. It intentionally excludes expression and formal-return
// summaries; those require call-site binding and are handled separately.
func (c *SummaryCapability) CertifiesLiteralReturn(name string, value value2.Value) bool {
	if c == nil || !c.Valid() || c.name != keyWithPolicy(name, c.policy, policy2.NameFunctions) || !value.Tracked() {
		return false
	}
	state := c.state
	return state.mayReturn && state.returnKnown && state.returnValue == value && state.pure &&
		len(state.dependencies) == 0 && len(state.globalDependencies) == 0 &&
		len(state.globalElementDependencies) == 0
}
