// Package graph owns source-bound CFG authority, topology, and region verification.
package graph

import (
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type VerifiedNode struct {
	Source        string
	Command       string
	Name          string
	Target        string
	DynamicTarget bool
	FormTarget    evidence.FormTargetProof
	Label         bool
	Optional      bool
	GuardGroup    uint32
	Condition     ExprCertificate
	operand       string
	constant      int
	constantKnown bool
	caseMatch     proofcfg.CaseMatch
	caseEmpty     bool
	forEmpty      bool
	forKnown      bool
	authorization summaryauth.CFGCallAuthorization
}

func (node VerifiedNode) Operand() string { return node.operand }
func (node VerifiedNode) EmptyCase() bool { return node.caseEmpty }

type VerifiedCFG struct {
	Nodes            []VerifiedNode
	FunctionIdentity string
	NamePolicy       NamePolicy
	SyntaxPolicy     SyntaxPolicy
	Profile          EngineProfile
	Authority        *CFGAuthority
	input            TopologyInput
	proof            summaryauth.CFGTopologyProof
}

func NewVerifiedCFG(input TopologyInput, proof summaryauth.CFGTopologyProof, conditions []ExprCertificate, authorizations []summaryauth.CFGCallAuthorization) (*VerifiedCFG, bool) {
	if !proof.Matches(input.Digest()) || len(conditions) != len(input.Nodes) || input.SourceCount < 0 || input.SourceCount+1 != len(input.Nodes) || input.Nodes[input.SourceCount].Source != "" || len(authorizations) != 0 && len(authorizations) != len(conditions) {
		return nil, false
	}
	nodes := make([]VerifiedNode, input.SourceCount)
	for i := range nodes {
		condition := conditions[i]
		n := input.Nodes[i]
		nodes[i] = VerifiedNode{Source: n.Source, Command: n.Command, Name: n.Name, Target: n.Target, DynamicTarget: n.DynamicTarget, FormTarget: n.FormTarget, Label: n.Label, Optional: n.Optional, GuardGroup: n.GuardGroup, Condition: condition, operand: n.Operand, constant: n.Constant, constantKnown: n.ConstantKnown, caseMatch: n.CaseMatch, caseEmpty: n.CaseEmpty, forEmpty: n.ForEmpty, forKnown: n.ForKnown}
		if len(authorizations) != 0 {
			nodes[i].authorization = authorizations[i]
		}
	}
	c := &VerifiedCFG{Nodes: nodes, FunctionIdentity: input.FunctionIdentity, NamePolicy: input.NamePolicy, SyntaxPolicy: input.SyntaxPolicy, Profile: input.Profile, Authority: input.Authority, input: input, proof: proof}
	return c, true
}

func (c VerifiedCFG) Valid() bool {
	if c.FunctionIdentity != c.input.FunctionIdentity || c.NamePolicy.Revision() != c.input.NamePolicy.Revision() || c.SyntaxPolicy.Revision() != c.input.SyntaxPolicy.Revision() || c.Profile != c.input.Profile || c.Authority != c.input.Authority || !c.proof.Matches(c.input.Digest()) || len(c.Nodes) != c.input.SourceCount || c.input.SourceCount+1 != len(c.input.Nodes) || c.input.Nodes[c.input.SourceCount].Source != "" {
		return false
	}
	for i, n := range c.Nodes {
		raw := c.input.Nodes[i]
		if n.Source != raw.Source || n.Command != raw.Command || n.Name != raw.Name || n.Target != raw.Target || n.DynamicTarget != raw.DynamicTarget || n.FormTarget != raw.FormTarget || n.Label != raw.Label || n.Optional != raw.Optional || n.GuardGroup != raw.GuardGroup || n.operand != raw.Operand || n.constant != raw.Constant || n.constantKnown != raw.ConstantKnown || n.caseMatch != raw.CaseMatch || n.caseEmpty != raw.CaseEmpty || n.forEmpty != raw.ForEmpty || n.forKnown != raw.ForKnown {
			return false
		}
	}
	return true
}

func VerifiedReachable(c VerifiedCFG) []bool {
	if !c.Valid() {
		return nil
	}
	return BuildTopology(c.input).Reachable(c.input.Overrides)
}

func AuthenticatedVerifiedNodes(c VerifiedCFG) []VerifiedNode {
	if !c.Valid() {
		return nil
	}
	return append([]VerifiedNode(nil), c.Nodes...)
}

func authenticatedCFGNodes(c VerifiedCFG) []VerifiedNode { return AuthenticatedVerifiedNodes(c) }
