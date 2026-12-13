package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

// BindArrayAggregate authenticates an aggregate against the complete
// consuming expression. The proof is issued only after the original
// aggregate verifier passes with aggregate replay proofs cleared.
func BindArrayAggregate(c *expr.ExprCertificate, witness ArrayAggregateWitness) bool {
	if c == nil || witness.CallNode == 0 || int(witness.CallNode) >= len(c.Nodes) || c.Source == "" {
		return false
	}
	full := *c
	full.AggregateProofs = nil
	aggregate := full
	aggregate.Root = witness.CallNode
	aggregate.Source = witness.Expression.Source
	aggregate.AggregateProofs = nil
	witness.Expression = aggregate
	call := c.Nodes[witness.CallNode]
	if call.Kind != expr.ExprCall || call.Symbol != witness.CallName {
		return false
	}
	result, ok := VerifyArrayAggregate(witness)
	if !ok {
		return false
	}
	facts := aggregateWitnessFactProjections(full, witness)
	proof, issued := evidence.IssueAggregateProof(evidence.AggregateProofInput{
		PolicyRevision: full.NamePolicy.Revision(), SyntaxRevision: full.SyntaxPolicy.Revision(), Profile: uint8(full.Profile),
		SourceSHA256: evidence.DigestText(full.Source), Array: witness.Array, Kind: uint8(witness.Kind), Axis: uint8(witness.Axis), Start: witness.Start, End: witness.End,
		DeclarationSHA256: evidence.DigestText(witness.Declaration.Source), SelectorsSHA256: digestAggregateSelectors(witness.Selectors), ElementsSHA256: digestAggregateElements(witness.Elements), ResultSHA256: digestAggregateValue(result),
		FactsSHA256: digestAggregateFacts(facts), Facts: facts, Node: witness.CallNode, CallName: witness.CallName, Result: projectAggregateValue(result),
	})
	if !issued {
		return false
	}
	if c.AggregateProofs == nil {
		c.AggregateProofs = make(map[uint32]evidence.AggregateProof)
	}
	c.AggregateProofs[witness.CallNode] = proof
	return true
}

func projectAggregateValue(value Value) evidence.ValueProjection {
	return evidence.ValueProjection{Kind: uint8(value.Kind), Min: value.Min, Max: value.Max, Text: value.Text}
}

func digestAggregateValue(value Value) string {
	return digestAggregateBytes([]byte{byte(value.Kind), byte(value.Min), byte(value.Max)}, []byte(value.Text))
}

func digestAggregateSelectors(selectors []ExprCertificate) string {
	parts := make([][]byte, 0, len(selectors))
	for _, selector := range selectors {
		parts = append(parts, []byte(selector.Source), []byte{byte(selector.Root)})
	}
	return digestAggregateBytes(parts...)
}

func digestAggregateElements(elements map[string]ExprCertificate) string {
	names := make([]string, 0, len(elements))
	for name := range elements {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([][]byte, 0, len(names)*2)
	for _, name := range names {
		certificate := elements[name]
		parts = append(parts, []byte(name), []byte(certificate.Source), []byte{byte(certificate.Root)})
	}
	return digestAggregateBytes(parts...)
}

func aggregateFactProjections(c expr.ExprCertificate) []evidence.FactProjection {
	seen := map[string]evidence.FactProjection{}
	for _, node := range c.Nodes {
		if node.Kind != expr.ExprFact || node.Symbol == "" {
			continue
		}
		fact := expr.Fact{Value: node.Value, Auth: node.Auth}
		present := node.Present
		if c.Facts != nil {
			if current, ok := c.Facts.Lookup(node.Symbol); ok {
				fact = current
			} else {
				fact = expr.Fact{}
				present = false
			}
		}
		seen[node.Symbol] = evidence.FactProjection{Name: node.Symbol, Auth: fact.Auth, Value: projectAggregateValue(fact.Value), Present: present}
	}
	result := make([]evidence.FactProjection, 0, len(seen))
	for _, fact := range seen {
		result = append(result, fact)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].Name < result[right].Name })
	return result
}

func aggregateWitnessFactProjections(expression expr.ExprCertificate, witness ArrayAggregateWitness) []evidence.FactProjection {
	seen := make(map[string]evidence.FactProjection)
	add := func(c expr.ExprCertificate) {
		for _, fact := range aggregateFactProjections(c) {
			current := fact
			if expression.Facts != nil {
				if value, ok := expression.Facts.Lookup(fact.Name); ok {
					current.Auth, current.Value = value.Auth, projectAggregateValue(value.Value)
				}
			}
			seen[current.Name] = current
		}
	}
	add(expression)
	for _, selector := range witness.Selectors {
		add(selector)
	}
	if witness.StartValue != nil {
		add(*witness.StartValue)
	}
	if witness.EndValue != nil {
		add(*witness.EndValue)
	}
	if witness.CharacterCount != nil {
		add(*witness.CharacterCount)
	}
	for _, element := range witness.Elements {
		add(element)
	}
	result := make([]evidence.FactProjection, 0, len(seen))
	for _, fact := range seen {
		result = append(result, fact)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].Name < result[right].Name })
	return result
}

func digestAggregateFacts(facts []evidence.FactProjection) string {
	return evidence.FactProjectionsDigest(facts)
}

func digestAggregateBytes(parts ...[]byte) string {
	sha := sha256.New()
	for _, part := range parts {
		sha.Write(part)
		sha.Write([]byte{0})
	}
	return hex.EncodeToString(sha.Sum(nil))
}
