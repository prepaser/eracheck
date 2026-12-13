package graph

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"strings"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ExprCertificate = expr.ExprCertificate
type ExprNode = expr.ExprNode
type LiteralReturnGate = gate.LiteralReturnGate
type ParameterizedReturnGate = gate.ParameterizedReturnGate
type NamePolicy = policy.NamePolicy
type SyntaxPolicy = policy.SyntaxPolicy
type EngineProfile = value.EngineProfile
type Value = value.Value

const (
	NameFunctions     = policy.NameFunctions
	ExprCall          = expr.ExprCall
	ExprBinary        = expr.ExprBinary
	ExprInteger       = expr.ExprInteger
	ExprString        = expr.ExprString
	ExprUnary         = expr.ExprUnary
	ExprConditional   = expr.ExprConditional
	SummaryProvenance = expr.SummaryProvenance
	LiteralProvenance = expr.LiteralProvenance
)

func gateKey(name string, names NamePolicy) string {
	result, _ := names.Normalize(NameFunctions, name)
	return result
}
func nodeArgs(c ExprCertificate, node ExprNode) ([]uint32, bool) {
	if uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return c.Args[node.First : node.First+node.Count], true
}

type LiteralDisabledRegion struct {
	Conditions []int
	Nodes      []int
}

func CertifiesLiteralDisabledRegion(certificate VerifiedCFG, witness LiteralDisabledRegion) bool {
	return CompileLiteralDisabledVerifier(certificate).Certifies(witness)
}

type LiteralDisabledVerifier struct {
	nodes     []VerifiedNode
	reachable []bool
}

func CompileLiteralDisabledVerifier(certificate VerifiedCFG) *LiteralDisabledVerifier {
	return &LiteralDisabledVerifier{
		nodes: authenticatedCFGNodes(certificate), reachable: VerifiedReachable(certificate),
	}
}

func (v *LiteralDisabledVerifier) Certifies(witness LiteralDisabledRegion) bool {
	if len(witness.Conditions) == 0 || len(witness.Nodes) == 0 {
		return false
	}
	if v == nil {
		return false
	}
	wanted, ok := unreachableWitnessNodes(witness.Nodes, v.reachable)
	if !ok {
		return false
	}
	covered := make(map[int]bool, len(wanted))
	seenConditions := make(map[int]bool, len(witness.Conditions))
	for _, conditionIndex := range witness.Conditions {
		if !coverLiteralDisabledCondition(v.nodes, v.reachable, conditionIndex, seenConditions, covered) {
			return false
		}
	}
	if len(covered) != len(wanted) {
		return false
	}
	for index := range wanted {
		if !covered[index] {
			return false
		}
	}
	return true
}

func coverLiteralDisabledCondition(nodes []VerifiedNode, reachable []bool, conditionIndex int, seen, covered map[int]bool) bool {
	if conditionIndex < 0 || conditionIndex >= len(nodes) || seen[conditionIndex] || !reachable[conditionIndex] {
		return false
	}
	seen[conditionIndex] = true
	condition := nodes[conditionIndex]
	value, ok := expr.VerifyLiteralCondition(condition.Operand(), condition.Condition)
	if !ok {
		return false
	}
	start, end, ok := literalDisabledBounds(nodes, conditionIndex, value)
	if !ok {
		return false
	}
	for index := start; index < end; index++ {
		if !reportableSourceNode(nodes[index]) {
			continue
		}
		if reachable[index] {
			return false
		}
		covered[index] = true
	}
	return true
}

type GateDisabledRegion struct {
	Conditions []int
	Nodes      []int
}

type ParameterizedNestedRegion struct {
	Condition int
	Nodes     []int
	Parent    GateDisabledRegion
}

type GateDisabledVerifier struct {
	nodes     []VerifiedNode
	reachable []bool
	policy    NamePolicy
	syntax    SyntaxPolicy
	profile   EngineProfile
	authority *CFGAuthority
}

func CertifiesGateDisabledRegion(certificate VerifiedCFG, gate LiteralReturnGate, witness GateDisabledRegion) bool {
	return CompileGateDisabledVerifier(certificate).Certifies(gate, witness)
}

func CertifiesParameterizedGateDisabledRegion(certificate VerifiedCFG, gate ParameterizedReturnGate, witness GateDisabledRegion) bool {
	return CompileGateDisabledVerifier(certificate).CertifiesParameterized(gate, witness)
}

func CertifiesParameterizedNestedRegion(certificate VerifiedCFG, gate ParameterizedReturnGate, witness ParameterizedNestedRegion) bool {
	return CompileGateDisabledVerifier(certificate).CertifiesParameterizedNested(gate, witness)
}

func CertifiesParameterizedCondition(certificate VerifiedCFG, gate ParameterizedReturnGate, condition int) bool {
	return CompileGateDisabledVerifier(certificate).CertifiesParameterizedCondition(gate, condition)
}

func CertifiesParameterizedNestedCondition(certificate VerifiedCFG, gate ParameterizedReturnGate, parent GateDisabledRegion, condition int) bool {
	return CompileGateDisabledVerifier(certificate).CertifiesParameterizedNestedCondition(gate, parent, condition)
}

func CompileGateDisabledVerifier(certificate VerifiedCFG) *GateDisabledVerifier {
	return &GateDisabledVerifier{
		nodes: authenticatedCFGNodes(certificate), reachable: VerifiedReachable(certificate),
		policy: certificate.NamePolicy, syntax: certificate.SyntaxPolicy, profile: certificate.Profile,
		authority: certificate.Authority,
	}
}

func (v *GateDisabledVerifier) Certifies(gate LiteralReturnGate, witness GateDisabledRegion) bool {
	if v == nil || len(witness.Conditions) == 0 || len(witness.Nodes) == 0 || !literalGateValid(gate, v.policy, v.syntax, v.profile) {
		return false
	}
	if _, ok := gate.Value(); !ok {
		return false
	}
	wanted, ok := unreachableWitnessNodes(witness.Nodes, v.reachable)
	if !ok {
		return false
	}
	covered := make(map[int]bool, len(wanted))
	seen := make(map[int]bool, len(witness.Conditions))
	for _, condition := range witness.Conditions {
		if !v.coverCondition(condition, gate, seen, covered) {
			return false
		}
	}
	if len(covered) != len(wanted) {
		return false
	}
	for index := range wanted {
		if !covered[index] {
			return false
		}
	}
	return true
}

func (v *GateDisabledVerifier) CertifiesParameterized(gate ParameterizedReturnGate, witness GateDisabledRegion) bool {
	if v == nil || len(witness.Conditions) == 0 || len(witness.Nodes) == 0 || gate.Name() == "" || !parameterizedGateValid(gate, v.policy, v.syntax, v.profile) {
		return false
	}
	wanted, ok := unreachableWitnessNodes(witness.Nodes, v.reachable)
	if !ok {
		return false
	}
	covered := make(map[int]bool, len(wanted))
	seen := make(map[int]bool, len(witness.Conditions))
	for _, condition := range witness.Conditions {
		if !v.coverParameterizedCondition(condition, gate, seen, covered) {
			return false
		}
	}
	if len(covered) != len(wanted) {
		return false
	}
	for index := range wanted {
		if !covered[index] {
			return false
		}
	}
	return true
}

func (v *GateDisabledVerifier) CertifiesParameterizedNested(gate ParameterizedReturnGate, witness ParameterizedNestedRegion) bool {
	if v == nil || !v.CertifiesParameterized(gate, witness.Parent) {
		return false
	}
	parent, ok := nestedParentNodes(witness.Parent)
	if !ok || !parent[witness.Condition] || witness.Condition < 0 || witness.Condition >= len(v.nodes) || v.reachable[witness.Condition] {
		return false
	}
	condition := v.nodes[witness.Condition]
	value, ok := verifyParameterizedGateCondition(condition.operand, condition.Condition, gate, v.authority, condition.authorization)
	if !ok {
		return false
	}
	start, end, ok := literalDisabledBounds(v.nodes, witness.Condition, value)
	if !ok {
		return false
	}
	return v.certifiesNestedNodes(witness.Nodes, start, end)
}

func (v *GateDisabledVerifier) CertifiesParameterizedCondition(gate ParameterizedReturnGate, condition int) bool {
	return v.certifiesParameterizedCondition(gate, condition, true)
}

func (v *GateDisabledVerifier) CertifiesParameterizedNestedCondition(gate ParameterizedReturnGate, parent GateDisabledRegion, condition int) bool {
	if v == nil || !v.CertifiesParameterized(gate, parent) {
		return false
	}
	covered, ok := nestedParentNodes(parent)
	return ok && covered[condition] && v.certifiesParameterizedCondition(gate, condition, false)
}

func (v *GateDisabledVerifier) certifiesParameterizedCondition(gate ParameterizedReturnGate, at int, requireReachable bool) bool {
	if v == nil || gate.Name() == "" || !parameterizedGateValid(gate, v.policy, v.syntax, v.profile) || at < 0 || at >= len(v.nodes) || v.reachable[at] != requireReachable {
		return false
	}
	condition := v.nodes[at]
	value, ok := verifyParameterizedGateCondition(condition.operand, condition.Condition, gate, v.authority, condition.authorization)
	if !ok {
		return false
	}
	start, end, ok := parameterizedConditionBounds(v.nodes, at, value)
	return ok && v.hasNoReportableDisabledBody(start, end)
}

func parameterizedConditionBounds(nodes []VerifiedNode, at, value int) (int, int, bool) {
	if value != 0 || at < 0 || at >= len(nodes) {
		return 0, 0, false
	}
	switch nodes[at].Command {
	case "SIF":
		if at+1 < len(nodes) {
			return at + 1, at + 2, true
		}
	case "IF", "ELSEIF":
		bodyEnd, _, ok := conditionalBounds(nodes, at)
		if ok {
			return at + 1, bodyEnd, true
		}
	}
	return 0, 0, false
}

func (v *GateDisabledVerifier) hasNoReportableDisabledBody(start, end int) bool {
	if start < 0 || end < start || end > len(v.nodes) {
		return false
	}
	for index := start; index < end; index++ {
		if reportableSourceNode(v.nodes[index]) || v.reachable[index] {
			return false
		}
	}
	return true
}

func nestedParentNodes(witness GateDisabledRegion) (map[int]bool, bool) {
	if len(witness.Nodes) == 0 {
		return nil, false
	}
	nodes := make(map[int]bool, len(witness.Nodes))
	for _, node := range witness.Nodes {
		if node < 0 || nodes[node] {
			return nil, false
		}
		nodes[node] = true
	}
	return nodes, true
}

func (v *GateDisabledVerifier) certifiesNestedNodes(witness []int, start, end int) bool {
	if start < 0 || end > len(v.nodes) || start >= end || len(witness) == 0 {
		return false
	}
	wanted := make(map[int]bool, len(witness))
	for _, index := range witness {
		if index < start || index >= end || wanted[index] {
			return false
		}
		wanted[index] = true
	}
	for index := start; index < end; index++ {
		if !reportableSourceNode(v.nodes[index]) {
			continue
		}
		if v.reachable[index] || !wanted[index] {
			return false
		}
		delete(wanted, index)
	}
	return len(wanted) == 0
}

func (v *GateDisabledVerifier) coverCondition(at int, gate LiteralReturnGate, seen, covered map[int]bool) bool {
	if at < 0 || at >= len(v.nodes) || seen[at] || !v.reachable[at] {
		return false
	}
	seen[at] = true
	condition := v.nodes[at]
	value, ok := verifyLiteralReturnGateCondition(condition.operand, condition.Condition, gate, v.authority, condition.authorization)
	if !ok {
		return false
	}
	start, end, ok := literalDisabledBounds(v.nodes, at, value)
	if !ok {
		return false
	}
	for index := start; index < end; index++ {
		if !reportableSourceNode(v.nodes[index]) {
			continue
		}
		if v.reachable[index] {
			return false
		}
		covered[index] = true
	}
	return true
}

func (v *GateDisabledVerifier) coverParameterizedCondition(at int, gate ParameterizedReturnGate, seen, covered map[int]bool) bool {
	if at < 0 || at >= len(v.nodes) || seen[at] || !v.reachable[at] {
		return false
	}
	seen[at] = true
	condition := v.nodes[at]
	value, ok := verifyParameterizedGateCondition(condition.operand, condition.Condition, gate, v.authority, condition.authorization)
	if !ok {
		return false
	}
	start, end, ok := literalDisabledBounds(v.nodes, at, value)
	if !ok {
		return false
	}
	for index := start; index < end; index++ {
		if !reportableSourceNode(v.nodes[index]) {
			continue
		}
		if v.reachable[index] {
			return false
		}
		covered[index] = true
	}
	return true
}

func unreachableWitnessNodes(indexes []int, reachable []bool) (map[int]bool, bool) {
	wanted := make(map[int]bool, len(indexes))
	for _, index := range indexes {
		if index < 0 || index >= len(reachable) || reachable[index] || wanted[index] {
			return nil, false
		}
		wanted[index] = true
	}
	return wanted, true
}

func literalDisabledBounds(nodes []VerifiedNode, at, value int) (int, int, bool) {
	switch nodes[at].Command {
	case "SIF":
		if value == 0 && at+1 < len(nodes) {
			return at + 1, at + 2, true
		}
		return 0, 0, false
	case "IF", "ELSEIF":
		bodyEnd, blockEnd, ok := conditionalBounds(nodes, at)
		if !ok {
			return 0, 0, false
		}
		if value == 0 {
			return at + 1, bodyEnd, at+1 < bodyEnd
		}
		return bodyEnd, blockEnd, bodyEnd < blockEnd
	default:
		return 0, 0, false
	}
}

func conditionalBounds(nodes []VerifiedNode, at int) (int, int, bool) {
	depth, bodyEnd := 0, -1
	for index := at + 1; index < len(nodes); index++ {
		switch nodes[index].Command {
		case "IF":
			depth++
		case "ENDIF":
			if depth == 0 {
				if bodyEnd < 0 {
					bodyEnd = index
				}
				return bodyEnd, index, true
			}
			depth--
		case "ELSEIF", "ELSE":
			if depth == 0 && bodyEnd < 0 {
				bodyEnd = index
			}
		}
	}
	return 0, 0, false
}

func reportableSourceNode(node VerifiedNode) bool {
	if node.Label || node.Command == "" || strings.HasPrefix(node.Command, "#") {
		return false
	}
	switch node.Command {
	case "ELSE", "ELSEIF", "ENDIF", "CASE", "CASEELSE", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST", "CATCH", "ENDCATCH", "FUNC", "ENDFUNC", "PPIF", "PPELSE", "PPELSEIF", "PPENDIF":
		return false
	default:
		return true
	}
}

func VerifyLiteralReturnGateConditionAuthorized(source string, certificate ExprCertificate, proof LiteralReturnGate, authority *CFGAuthority, authorization summaryauth.CFGCallAuthorization) (int, bool) {
	return verifyLiteralReturnGateCondition(source, certificate, proof, authority, authorization)
}

func VerifyParameterizedGateConditionAuthorized(source string, certificate ExprCertificate, proof ParameterizedReturnGate, authority *CFGAuthority, authorization summaryauth.CFGCallAuthorization) (int, bool) {
	return verifyParameterizedGateCondition(source, certificate, proof, authority, authorization)
}

func VerifyLiteralReturnGateCondition(source string, certificate ExprCertificate, gate LiteralReturnGate) (int, bool) {
	return verifyLiteralReturnGateCondition(source, certificate, gate, nil, summaryauth.CFGCallAuthorization{})
}

func verifyLiteralReturnGateCondition(source string, certificate ExprCertificate, gate LiteralReturnGate, authority *CFGAuthority, authorization summaryauth.CFGCallAuthorization) (int, bool) {
	value, ok := gate.Value()
	if !ok || !literalGateValid(gate, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile) || !gateSummaryMatchesContext(certificate, gate.Name(), gate.Revision(), authority, authorization) || !expr.VerifySourceExpression(source, certificate) {
		return 0, false
	}
	actual, calls, ok := replayGateExpression(certificate, certificate.Root, gate.Name(), value, make([]bool, len(certificate.Nodes)))
	if !ok || calls != 1 || !actual.Constant() {
		return 0, false
	}
	alternate, alternateCalls, ok := replayGateExpression(certificate, certificate.Root, gate.Name(), 1-value, make([]bool, len(certificate.Nodes)))
	if !ok || alternateCalls != 1 || !alternate.Constant() || (actual.Min == 0) == (alternate.Min == 0) {
		return 0, false
	}
	return actual.Min, true
}

// VerifyParameterizedGateCondition accepts only GATE(0) or
// GATE(0) && <remainder>. The latter is safe because a certified zero result
// short-circuits before the remainder is evaluated.
func VerifyParameterizedGateCondition(source string, certificate ExprCertificate, gate ParameterizedReturnGate) (int, bool) {
	return verifyParameterizedGateCondition(source, certificate, gate, nil, summaryauth.CFGCallAuthorization{})
}

func verifyParameterizedGateCondition(source string, certificate ExprCertificate, gate ParameterizedReturnGate, authority *CFGAuthority, authorization summaryauth.CFGCallAuthorization) (int, bool) {
	if gate.Name() == "" || !parameterizedGateValid(gate, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile) || !gateSummaryMatchesContext(certificate, gate.Name(), gate.Revision(), authority, authorization) || !expr.VerifySourceExpression(source, certificate) || parameterizedGateCallCount(certificate, certificate.Root, gate.Name()) != 1 {
		return 0, false
	}
	root := certificate.Root
	if parameterizedGateCall(certificate, root, gate.Name()) {
		value, ok := gate.EvaluateLiteralZero()
		return value, ok && value == 0
	}
	if !parameterizedGateLeftmostCall(certificate, root, gate.Name()) {
		return 0, false
	}
	value, ok := gate.EvaluateLiteralZero()
	return value, ok && value == 0
}

func gateSummaryMatchesContext(certificate ExprCertificate, name string, revision source.Revision, authority *CFGAuthority, authorization summaryauth.CFGCallAuthorization) bool {
	if certificate.Summaries == nil {
		return authority == nil
	}
	normalized, ok := certificate.NamePolicy.Normalize(NameFunctions, name)
	if !ok || normalized == "" {
		return authority == nil
	}
	proof, ok := certificate.Summaries.LookupSummaryProof(name)
	if !ok || !proof.Valid() || proof.Name() != normalized || EngineProfile(proof.Profile()) != certificate.Profile || proof.PolicyRevision() != certificate.NamePolicy.Revision() || proof.SyntaxRevision() != certificate.SyntaxPolicy.Revision() {
		return authority == nil
	}
	proofRevision := source.Revision{Identity: proof.Identity(), SHA256: proof.SourceSHA256()}
	if revision.Valid() && !revision.Matches(proofRevision) {
		return false
	}
	if authority == nil {
		return true
	}
	if !revision.Valid() || revision.Identity != proof.Identity() || revision.SHA256 != proof.SourceSHA256() {
		return false
	}
	return gateProofMatchesAuthority(authority, proof, authorization)
}

func gateProofMatchesAuthority(authority *CFGAuthority, proof evidence.SummaryCallProof, authorization summaryauth.CFGCallAuthorization) bool {
	if authority == nil || !authority.Valid() || !proof.Valid() {
		return false
	}
	catalog := authority.Catalog()
	return catalog != nil && catalog.SnapshotCurrent() && authorization.Matches(proof, catalog.Digest(), catalog.SourceRevision()) && authority.Valid()
}

func parameterizedGateValid(g ParameterizedReturnGate, names NamePolicy, syntax SyntaxPolicy, profile EngineProfile) bool {
	return g.Name() != "" && g.Policy().Revision() == names.Revision() && g.Syntax().Revision() == syntax.Revision() && g.Profile() == profile
}

func literalGateValid(g LiteralReturnGate, names NamePolicy, syntax SyntaxPolicy, profile EngineProfile) bool {
	return g.Name() != "" && g.Policy().Revision() == names.Revision() && g.Syntax().Revision() == syntax.Revision() && g.Profile() == profile && g.Name() == gateKey(g.Name(), g.Policy())
}

func parameterizedGateCallCount(certificate ExprCertificate, id uint32, name string) int {
	seen := make([]bool, len(certificate.Nodes))
	var count func(uint32) int
	count = func(current uint32) int {
		if current == 0 || int(current) >= len(certificate.Nodes) || seen[current] {
			return 0
		}
		seen[current] = true
		node := certificate.Nodes[current]
		total := 0
		if node.Kind == ExprCall && gateKey(node.Symbol, certificate.NamePolicy) == name {
			total++
		}
		total += count(node.Left) + count(node.Right) + count(node.Third)
		arguments, ok := nodeArgs(certificate, node)
		if !ok {
			return 0
		}
		for _, argument := range arguments {
			total += count(argument)
		}
		return total
	}
	return count(id)
}

func parameterizedGateLeftmostCall(certificate ExprCertificate, id uint32, name string) bool {
	if parameterizedGateCall(certificate, id, name) {
		return true
	}
	if id == 0 || int(id) >= len(certificate.Nodes) {
		return false
	}
	node := certificate.Nodes[id]
	return node.Kind == ExprBinary && node.Symbol == "&&" && parameterizedGateLeftmostCall(certificate, node.Left, name)
}

func parameterizedGateCall(certificate ExprCertificate, id uint32, name string) bool {
	if id == 0 || int(id) >= len(certificate.Nodes) {
		return false
	}
	node := certificate.Nodes[id]
	arguments, ok := nodeArgs(certificate, node)
	if !ok || node.Kind != ExprCall || node.Provenance != SummaryProvenance ||
		gateKey(node.Symbol, certificate.NamePolicy) != name || len(arguments) != 1 {
		return false
	}
	actual := arguments[0]
	if actual == 0 || int(actual) >= len(certificate.Nodes) {
		return false
	}
	literal := certificate.Nodes[actual]
	return literal.Kind == ExprInteger && literal.Provenance == LiteralProvenance && literal.Value == value.Constant(0)
}

func replayGateExpression(c ExprCertificate, id uint32, name string, gateValue int, visiting []bool) (Value, int, bool) {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return value.Unknown(), 0, false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	replay := func(child uint32) (Value, int, bool) {
		return replayGateExpression(c, child, name, gateValue, visiting)
	}
	switch node.Kind {
	case ExprInteger:
		return node.Value, 0, node.Provenance == LiteralProvenance && node.Value.Constant()
	case ExprString:
		return value.String(node.Symbol), 0, node.Provenance == LiteralProvenance
	case ExprUnary:
		value, calls, ok := replay(node.Left)
		value, ok = expr.ReplayUnaryValue(node.Symbol, value, ok)
		return value, calls, ok
	case ExprBinary:
		left, leftCalls, leftOK := replay(node.Left)
		if !leftOK {
			return value.Unknown(), leftCalls, false
		}
		if value, short := pksyntax.ShortCircuit(node.Symbol, left); short {
			return value, leftCalls, true
		}
		right, rightCalls, rightOK := replay(node.Right)
		value, ok := expr.ReplayBinaryValues(node.Symbol, left, true, right, rightOK)
		return value, leftCalls + rightCalls, ok
	case ExprConditional:
		return replayGateConditional(node, replay)
	case ExprCall:
		return replayLiteralGateCall(c, node, name, gateValue)
	default:
		return value.Unknown(), 0, false
	}
}

func replayGateConditional(node ExprNode, replay func(uint32) (Value, int, bool)) (Value, int, bool) {
	condition, conditionCalls, conditionOK := replay(node.Left)
	if !conditionOK || !condition.Constant() {
		return value.Unknown(), conditionCalls, false
	}
	if condition.Min != 0 {
		value, calls, ok := replay(node.Right)
		return value, conditionCalls + calls, ok
	}
	value, calls, ok := replay(node.Third)
	return value, conditionCalls + calls, ok
}

func replayLiteralGateCall(c ExprCertificate, node ExprNode, name string, gateValue int) (Value, int, bool) {
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 0 || node.Provenance != SummaryProvenance ||
		gateKey(node.Symbol, c.NamePolicy) != name {
		return value.Unknown(), 0, false
	}
	return value.Constant(gateValue), 1, true
}
