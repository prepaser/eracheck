package graph

import (
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
)

type CaseMatch uint8

const (
	CaseUnknown CaseMatch = iota
	CaseNo
	CaseYes
	CaseEmpty
	CaseElse
)

type Node struct {
	Source        string
	Command       string
	Name          string
	Target        string
	DynamicTarget bool
	FormTarget    *evidence.FormTargetBinding
	Label         bool
	Condition     ExprCertificate
	constant      int
	constantKnown bool
	caseMatch     CaseMatch
	caseEmpty     bool
	forEmpty      bool
	forKnown      bool
	operand       string
}

func (n Node) Operand() string                  { return n.operand }
func (n Node) EmptyCase() bool                  { return n.caseEmpty }
func (n Node) Constant() (int, bool)            { return n.constant, n.constantKnown }
func (n Node) CaseMatch() CaseMatch             { return n.caseMatch }
func (n Node) ForBounds() (bool, bool)          { return n.forEmpty, n.forKnown }
func (n *Node) SetOperand(v string)             { n.operand = v }
func (n *Node) SetConstant(v int, known bool)   { n.constant, n.constantKnown = v, known }
func (n *Node) SetCase(v CaseMatch, empty bool) { n.caseMatch, n.caseEmpty = v, empty }
func (n *Node) SetForBounds(empty, known bool)  { n.forEmpty, n.forKnown = empty, known }

type CFGCertificate struct {
	Nodes                   []Node
	FunctionIdentity        string
	NamePolicy              NamePolicy
	SyntaxPolicy            SyntaxPolicy
	Profile                 EngineProfile
	Authority               *CFGAuthority
	Available               map[string]bool
	ClosedProfile           bool
	NonReturning            []bool
	NonReturningTargets     map[string]bool
	unknownTryFallbacks     bool
	unknownEmptyCases       bool
	unknownConditions       bool
	parameterizedConditions map[int]gate.ParameterizedReturnGate
}

func (c CFGCertificate) NonReturningOverrides() []bool {
	if c.Authority != nil {
		return nil
	}
	return c.NonReturning
}
func (c CFGCertificate) UnknownTryFallbacks() bool { return c.unknownTryFallbacks }
func (c CFGCertificate) UnknownEmptyCases() bool   { return c.unknownEmptyCases }
func (c CFGCertificate) UnknownConditions() bool   { return c.unknownConditions }
func (c CFGCertificate) ParameterizedCondition(index int) (gate.ParameterizedReturnGate, bool) {
	v, ok := c.parameterizedConditions[index]
	return v, ok
}
func (c *CFGCertificate) SetParameterizedCondition(index int, g gate.ParameterizedReturnGate) {
	if c.parameterizedConditions == nil {
		c.parameterizedConditions = make(map[int]gate.ParameterizedReturnGate)
	}
	c.parameterizedConditions[index] = g
}
func (c CFGCertificate) WithUnknownConditions() CFGCertificate {
	c.Nodes = append([]Node(nil), c.Nodes...)
	c.unknownConditions = true
	for i := range c.Nodes {
		c.Nodes[i].Condition = ExprCertificate{}
	}
	return c
}
func (c CFGCertificate) WithUnknownTryFallbacks() CFGCertificate {
	c.unknownTryFallbacks = true
	return c
}
func (c CFGCertificate) WithUnknownEmptyCases() CFGCertificate { c.unknownEmptyCases = true; return c }
