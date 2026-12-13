package engine

func (c *summaryVerificationContext) promoteSummaryPosts(functions []SummaryFunction) []string {
	var changed []string
	for _, function := range functions {
		name := c.functionKey(function.Name)
		state, exists := c.states[name]
		if !exists {
			continue
		}
		bound := c.signatureFor(function) && c.callClaims[name]
		if c.metrics != nil {
			c.metrics.promotions += 2
		}
		certified := c.nameCounts[name] == 1 && bound && state.characterCountKnown &&
			state.characterCount == function.ClaimCharacterCount
		resources := certifiedSummaryResources(function, state, bound)
		modified := state.characterCountCertified != certified ||
			!sameStringSummaryKnown(state.resourcesCertified, resources)
		if !modified {
			continue
		}
		state.characterCountCertified = certified
		state.resourcesCertified = resources
		c.states[name] = state
		changed = append(changed, name)
	}
	return changed
}
