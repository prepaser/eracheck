package expr

import (
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

func authenticatedAggregateProof(c ExprCertificate, id uint32, node ExprNode) (evidence.AggregateProof, bool) {
	proof, ok := c.AggregateProofs[id]
	if !ok || !proof.Valid() || !aggregateFactsMatch(c, proof) || proof.Node() != id ||
		proof.PolicyRevision() != c.NamePolicy.Revision() || proof.SyntaxRevision() != c.SyntaxPolicy.Revision() || proof.Profile() != uint8(c.Profile) ||
		proof.CallName() != node.Symbol || proof.SourceSHA256() != evidence.DigestText(c.Source) || proof.Array() == "" {
		return evidence.AggregateProof{}, false
	}
	children, ok := nodeArgs(c, node)
	if !ok || len(children) == 0 || int(children[0]) >= len(c.Nodes) ||
		!c.NamePolicy.Equal(NameVariables, c.Nodes[children[0]].Symbol, proof.Array()) {
		return evidence.AggregateProof{}, false
	}
	return proof, true
}

func aggregateFactsMatch(c ExprCertificate, proof evidence.AggregateProof) bool {
	if proof.FactsSHA256() == "" {
		return true
	}
	seen := map[string]evidence.FactProjection{}
	for _, node := range c.Nodes {
		if node.Kind != ExprFact || node.Symbol == "" {
			continue
		}
		fact := Fact{Value: node.Value, Auth: node.Auth}
		present := node.Present
		if c.Facts != nil {
			if current, ok := c.Facts.Lookup(node.Symbol); ok {
				fact = current
			} else {
				fact = Fact{}
				present = false
			}
		}
		seen[node.Symbol] = evidence.FactProjection{Name: node.Symbol, Auth: fact.Auth, Value: evidence.ValueProjection{Kind: uint8(fact.Value.Kind), Min: fact.Value.Min, Max: fact.Value.Max, Text: fact.Value.Text}, Present: present}
	}
	for _, expected := range proof.Facts() {
		if _, present := seen[expected.Name]; present {
			continue
		}
		fact := evidence.FactProjection{Name: expected.Name}
		if c.Facts != nil {
			if current, ok := c.Facts.Lookup(expected.Name); ok {
				fact.Auth = current.Auth
				fact.Value = evidence.ValueProjection{Kind: uint8(current.Value.Kind), Min: current.Value.Min, Max: current.Value.Max, Text: current.Value.Text}
				fact.Present = true
			}
		}
		seen[fact.Name] = fact
	}
	facts := make([]evidence.FactProjection, 0, len(seen))
	for _, fact := range seen {
		facts = append(facts, fact)
	}
	sort.Slice(facts, func(left, right int) bool { return facts[left].Name < facts[right].Name })
	return proof.MatchesFacts(facts)
}
