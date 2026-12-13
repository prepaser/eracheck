package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type BranchReturnGate struct {
	name     string
	evidence ParameterizedGateEvidence
	program  *branchReturnProgram
}

type branchReturnProgram struct {
	arena         *syntax.Arena
	name          string
	policy        pkpolicy.NamePolicy
	syntax        pkpolicy.SyntaxPolicy
	profile       pkvalue.EngineProfile
	parameters    []string
	refParameters []bool
	refDimensions [][]int
	defaults      []pkvalue.Value
	defaultKnown  []bool
	root          *branchReturnNode
}

type branchReturnNode struct {
	condition syntax.Ref
	whenTrue  *branchReturnNode
	whenFalse *branchReturnNode
	value     syntax.Ref
}

func (g BranchReturnGate) Name() string { return g.name }

func (g BranchReturnGate) Evidence() ParameterizedGateEvidence {
	result := g.evidence
	result.Helpers = append([]ParameterizedGateHelperEvidence(nil), result.Helpers...)
	return result
}

func (g BranchReturnGate) Policy() pkpolicy.NamePolicy {
	if g.program == nil {
		return pkpolicy.NamePolicy{}
	}
	return g.program.policy
}
func (g BranchReturnGate) Syntax() pkpolicy.SyntaxPolicy {
	if g.program == nil {
		return pkpolicy.SyntaxPolicy{}
	}
	return g.program.syntax
}
func (g BranchReturnGate) Profile() pkvalue.EngineProfile {
	if g.program == nil {
		return pkvalue.EngineCommon
	}
	return g.program.profile
}

func (g BranchReturnGate) Fingerprint() string {
	if g.name == "" || g.program == nil || g.program.root == nil {
		return ""
	}
	h := evidence.NewDigest()
	h.WriteString(g.name)
	h.WriteString(g.program.policy.Revision())
	h.WriteString(g.program.syntax.Revision())
	h.WriteUint64(uint64(g.program.profile))
	h.WriteString(g.evidence.DefinitionIdentity)
	h.WriteString(g.evidence.DefinitionSHA256)
	for _, parameter := range g.program.parameters {
		h.WriteString(parameter)
	}
	for index, ref := range g.program.refParameters {
		if !ref {
			continue
		}
		h.WriteString("REF")
		h.WriteUint64(uint64(index))
		if index < len(g.program.refDimensions) {
			h.WriteUint64(uint64(len(g.program.refDimensions[index])))
			for _, dimension := range g.program.refDimensions[index] {
				h.WriteUint64(uint64(dimension))
			}
		}
	}
	for index, known := range g.program.defaultKnown {
		if known && index < len(g.program.defaults) {
			h.WriteString("default")
			h.WriteUint64(uint64(index))
			writeBranchHashValue(h, g.program.defaults[index])
		} else if known {
			h.WriteString("invalid-default")
			h.WriteUint64(uint64(index))
		}
	}
	var walk func(*branchReturnNode)
	walk = func(node *branchReturnNode) {
		if node == nil {
			h.WriteString("nil")
			return
		}
		hashBranchExpression(h, node.condition)
		hashBranchExpression(h, node.value)
		walk(node.whenTrue)
		walk(node.whenFalse)
	}
	walk(g.program.root)
	return hex.EncodeToString(h.Sum(nil))
}

func hashBranchExpression(h *evidence.Digest, expression syntax.Ref) {
	if !expression.Valid() {
		h.WriteString("invalid")
		return
	}
	node := expression.Node()
	h.WriteUint64(uint64(node.Kind))
	h.WriteString(expression.Symbol())
	h.WriteUint64(uint64(int64(node.Value)))
	hashBranchExpression(h, expression.Child(node.Left))
	hashBranchExpression(h, expression.Child(node.Right))
	hashBranchExpression(h, expression.Child(node.Third))
	for index := range int(node.Count) {
		hashBranchExpression(h, expression.Arg(index))
	}
}

// Evaluate binds exact numeric actuals and authenticated trailing defaults.
func (g BranchReturnGate) Evaluate(actuals []pkvalue.Value) (pkvalue.Value, bool) {
	return g.EvaluateWithRefs(actuals, nil)
}

// EvaluateWithRefs evaluates exact numeric actuals and exact REF element
// values. REF entries are keyed by formal element suffix.
func (g BranchReturnGate) EvaluateWithRefs(actuals []pkvalue.Value, refs map[int]map[string]pkvalue.Value) (pkvalue.Value, bool) {
	if g.name == "" || g.program == nil || g.program.root == nil {
		return pkvalue.Unknown(), false
	}
	actuals, ok := g.program.normalizeActuals(actuals)
	if !ok {
		return pkvalue.Unknown(), false
	}
	value, ok := g.program.evaluate(g.program.root, actuals, refs)
	if !ok || !value.Constant() || value.Kind != pkvalue.IntegerValue {
		return pkvalue.Unknown(), false
	}
	return value, true
}

func (p *branchReturnProgram) normalizeActuals(actuals []pkvalue.Value) ([]pkvalue.Value, bool) {
	if p == nil || len(actuals) > len(p.parameters) {
		return nil, false
	}
	values := actuals
	if len(actuals) < len(p.parameters) {
		values = make([]pkvalue.Value, len(p.parameters))
		copy(values, actuals)
	}
	for index := range values {
		if index >= len(actuals) {
			if index >= len(p.defaultKnown) || !p.defaultKnown[index] ||
				index >= len(p.defaults) || p.defaults[index].Kind != pkvalue.IntegerValue ||
				!p.defaults[index].Constant() || index < len(p.refParameters) && p.refParameters[index] {
				return nil, false
			}
			values[index] = p.defaults[index]
			continue
		}
		if index < len(p.refParameters) && p.refParameters[index] {
			if values[index].Kind != pkvalue.UnknownValue {
				return nil, false
			}
			continue
		}
		if !values[index].Constant() || values[index].Kind != pkvalue.IntegerValue {
			return nil, false
		}
	}
	return values, true
}

type branchReturnParser struct {
	function BranchSource
	program  *branchReturnProgram
	nodes    []BranchSourceNode
	at       int
	depth    int
}

func (p *branchReturnParser) parse() (*branchReturnNode, bool) {
	p.nodes = p.function.Nodes
	root, ok := p.sequence(nil)
	return root, ok && p.atEnd()
}

func (p *branchReturnParser) atEnd() bool {
	p.skipMetadata()
	return p.at == len(p.nodes)
}

func (p *branchReturnParser) skipMetadata() {
	for p.at < len(p.nodes) {
		source := strings.TrimSpace(p.nodes[p.at].Source)
		if source == "" || strings.HasPrefix(source, ";") {
			p.at++
			continue
		}
		command, _ := branchCommand(p.nodes[p.at])
		switch command {
		case "#FUNCTION", "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE", "#ARGSIZE", "#ARGSSIZE":
			p.at++
		default:
			return
		}
	}
}

func (p *branchReturnParser) sequence(stop map[string]bool) (*branchReturnNode, bool) {
	p.skipMetadata()
	if p.at >= len(p.nodes) {
		return nil, false
	}
	command, operand := branchCommand(p.nodes[p.at])
	if stop != nil && stop[command] {
		return nil, false
	}
	switch command {
	case "RETURNF":
		p.at++
		expression, ok := p.expression(operand, true)
		if !ok {
			return nil, false
		}
		p.skipMetadata()
		if p.at < len(p.nodes) {
			next, _ := branchCommand(p.nodes[p.at])
			if stop == nil || !stop[next] {
				return nil, false
			}
		}
		return &branchReturnNode{value: expression}, true
	case "IF":
		return p.ifBlock(operand)
	default:
		return nil, false
	}
}

func (p *branchReturnParser) ifBlock(firstCondition string) (*branchReturnNode, bool) {
	if p.depth >= 64 {
		return nil, false
	}
	condition, ok := p.expression(firstCondition, false)
	if !ok {
		return nil, false
	}
	p.at++
	p.depth++
	trueBranch, ok := p.sequence(map[string]bool{"ELSEIF": true, "ELSE": true, "ENDIF": true})
	p.depth--
	if !ok {
		return nil, false
	}
	branches := []struct {
		condition syntax.Ref
		value     *branchReturnNode
	}{{condition: condition, value: trueBranch}}
	var elseBranch *branchReturnNode
	hasElse := false
	for {
		p.skipMetadata()
		if p.at >= len(p.nodes) {
			return nil, false
		}
		command, operand := branchCommand(p.nodes[p.at])
		switch command {
		case "ELSEIF":
			condition, valid := p.expression(operand, false)
			if !valid {
				return nil, false
			}
			p.at++
			p.depth++
			branch, valid := p.sequence(map[string]bool{"ELSEIF": true, "ELSE": true, "ENDIF": true})
			p.depth--
			if !valid {
				return nil, false
			}
			branches = append(branches, struct {
				condition syntax.Ref
				value     *branchReturnNode
			}{condition, branch})
		case "ELSE":
			if hasElse || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			hasElse = true
			p.at++
			p.depth++
			elseBranch, ok = p.sequence(map[string]bool{"ENDIF": true})
			p.depth--
			if !ok {
				return nil, false
			}
		case "ENDIF":
			if !hasElse || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			p.at++
			for i := len(branches) - 1; i >= 0; i-- {
				elseBranch = &branchReturnNode{
					condition: branches[i].condition,
					whenTrue:  branches[i].value,
					whenFalse: elseBranch,
				}
			}
			return elseBranch, true
		default:
			return nil, false
		}
	}
}

func (p *branchReturnParser) expression(source string, allowRef bool) (syntax.Ref, bool) {
	expression, ok := syntax.Parse(p.program.arena, strings.TrimSpace(source), p.function.NamePolicy, p.function.SyntaxPolicy)
	if !ok {
		return expression, false
	}
	if allowRef && branchExpressionHasRefBase(expression, p.program.parameters, p.program.refParameters, p.program.policy) {
		return expression, branchRefArithmeticExpression(expression, p.program.parameters, p.program.refParameters, p.program.refDimensions, p.program.policy)
	}
	return expression, branchNumericExpression(expression, p.program.parameters, p.program.refParameters, p.program.refDimensions, allowRef, true, p.program.policy)
}

func branchExpressionHasRefBase(expression syntax.Ref, parameters []string, refs []bool, policies ...pkpolicy.NamePolicy) bool {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	if node.Kind == syntax.Array {
		base, _ := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		for index, parameter := range parameters {
			formal, _ := policy.Normalize(pkpolicy.NameVariables, parameter)
			if colon := strings.IndexByte(formal, ':'); colon >= 0 {
				formal = formal[:colon]
			}
			if index < len(refs) && refs[index] && base == formal {
				return true
			}
		}
	}
	for _, child := range []syntax.Ref{
		expression.Child(node.Left), expression.Child(node.Right), expression.Child(node.Third),
	} {
		if branchExpressionHasRefBase(child, parameters, refs, policy) {
			return true
		}
	}
	for index := range int(node.Count) {
		if branchExpressionHasRefBase(expression.Arg(index), parameters, refs, policy) {
			return true
		}
	}
	return false
}

func branchRefArithmeticExpression(expression syntax.Ref, parameters []string, refs []bool, dimensions [][]int, policies ...pkpolicy.NamePolicy) bool {
	count, ok := branchRefArithmeticParts(expression, parameters, refs, dimensions, policies...)
	return ok && count == 1
}

func branchRefArithmeticParts(expression syntax.Ref, parameters []string, refs []bool, dimensions [][]int, policies ...pkpolicy.NamePolicy) (int, bool) {
	if !expression.Valid() {
		return 0, false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return 0, true
	case syntax.Identifier:
		return 0, false
	case syntax.Array:
		if _, ok := branchRefFormalIndex(expression, parameters, refs, dimensions, policies...); ok {
			return 1, true
		}
		return 0, false
	case syntax.Unary:
		if expression.Symbol() != "+" && expression.Symbol() != "-" {
			return 0, false
		}
		count, ok := branchRefArithmeticParts(expression.Child(node.Left), parameters, refs, dimensions, policies...)
		return count, ok && count == 0
	case syntax.Binary:
		if expression.Symbol() != "+" && expression.Symbol() != "-" && expression.Symbol() != "*" {
			return 0, false
		}
		left, leftOK := branchRefArithmeticParts(expression.Child(node.Left), parameters, refs, dimensions, policies...)
		right, rightOK := branchRefArithmeticParts(expression.Child(node.Right), parameters, refs, dimensions, policies...)
		return left + right, leftOK && rightOK && left+right <= 1
	default:
		return 0, false
	}
}

func branchNumericExpression(expression syntax.Ref, parameters []string, refs []bool, dimensions [][]int, allowRef, root bool, policies ...pkpolicy.NamePolicy) bool {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, _ := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		for index, parameter := range parameters {
			if index < len(refs) && refs[index] {
				continue
			}
			base, _ := policy.Normalize(pkpolicy.NameVariables, parameter)
			if index := strings.IndexByte(base, ':'); index >= 0 && strings.HasSuffix(base, ":0") {
				base = base[:index]
			} else {
				base = ""
			}
			parameterName, _ := policy.Normalize(pkpolicy.NameVariables, parameter)
			if name == base || name == parameterName {
				return true
			}
		}
		return false
	case syntax.Array:
		if node.Count == 0 || int(node.Count) > 2 {
			return false
		}
		if index, ok := branchRefFormalIndex(expression, parameters, refs, dimensions, policy); ok {
			return allowRef && root && index >= 0
		}
		target, _ := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		for offset := range int(node.Count) {
			child := expression.Arg(offset).Node()
			if child.Kind != syntax.Integer || child.Value < 0 {
				return false
			}
			target += ":" + strconv.Itoa(child.Value)
		}
		return branchScalarFormalIndex(target, parameters, refs, policy) >= 0
	case syntax.Unary:
		switch expression.Symbol() {
		case "+", "-", "!", "~":
			return branchNumericExpression(expression.Child(node.Left), parameters, refs, dimensions, allowRef, false, policy)
		default:
			return false
		}
	case syntax.Binary:
		return branchNumericExpression(expression.Child(node.Left), parameters, refs, dimensions, allowRef, false, policy) &&
			branchNumericExpression(expression.Child(node.Right), parameters, refs, dimensions, allowRef, false, policy)
	case syntax.Conditional:
		return branchNumericExpression(expression.Child(node.Left), parameters, refs, dimensions, allowRef, false, policy) &&
			branchNumericExpression(expression.Child(node.Right), parameters, refs, dimensions, allowRef, false, policy) &&
			branchNumericExpression(expression.Child(node.Third), parameters, refs, dimensions, allowRef, false, policy)
	default:
		return false
	}
}

func branchRefFormalIndex(expression syntax.Ref, parameters []string, refs []bool, dimensions [][]int, policies ...pkpolicy.NamePolicy) (int, bool) {
	if !expression.Valid() {
		return -1, false
	}
	node := expression.Node()
	if node.Kind != syntax.Array || node.Count == 0 || int(node.Count) > 2 {
		return -1, false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	base, _ := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
	for index, parameter := range parameters {
		if index >= len(refs) || !refs[index] {
			continue
		}
		formal, _ := policy.Normalize(pkpolicy.NameVariables, parameter)
		if colon := strings.IndexByte(formal, ':'); colon >= 0 {
			formal = formal[:colon]
		}
		if formal == base && index < len(dimensions) && len(dimensions[index]) == int(node.Count) {
			for offset := range int(node.Count) {
				if !branchRefCoordinate(expression.Arg(offset), parameters, refs, policy) {
					return -1, false
				}
			}
			return index, true
		}
	}
	return -1, false
}

func branchScalarFormalIndex(target string, parameters []string, refs []bool, policies ...pkpolicy.NamePolicy) int {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	target, _ = policy.Normalize(pkpolicy.NameVariables, target)
	for index, parameter := range parameters {
		if index < len(refs) && refs[index] {
			continue
		}
		parameter, _ = policy.Normalize(pkpolicy.NameVariables, parameter)
		if target == parameter || strings.HasSuffix(target, ":0") && strings.TrimSuffix(target, ":0") == parameter ||
			strings.HasSuffix(parameter, ":0") && strings.TrimSuffix(parameter, ":0") == target {
			return index
		}
	}
	return -1
}

func branchRefCoordinate(expression syntax.Ref, parameters []string, refs []bool, policies ...pkpolicy.NamePolicy) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	if node.Kind == syntax.Integer {
		return node.Value >= 0
	}
	if node.Kind == syntax.Identifier {
		return branchScalarFormalIndex(expression.Symbol(), parameters, refs, policies...) >= 0
	}
	if node.Kind == syntax.Binary && (expression.Symbol() == "+" || expression.Symbol() == "-") {
		_, _, ok := branchRefIndexFormalOffset(expression, parameters, refs, policies...)
		return ok
	}
	if node.Kind != syntax.Array || node.Count == 0 || node.Count > 2 {
		return false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	target, _ := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
	for offset := range int(node.Count) {
		child := expression.Arg(offset).Node()
		if child.Kind != syntax.Integer || child.Value < 0 {
			return false
		}
		target += ":" + strconv.Itoa(child.Value)
	}
	return branchScalarFormalIndex(target, parameters, refs, policy) >= 0
}

func (p *branchReturnProgram) evaluate(node *branchReturnNode, actuals []pkvalue.Value, refs map[int]map[string]pkvalue.Value) (pkvalue.Value, bool) {
	if node == nil {
		return pkvalue.Unknown(), false
	}
	if node.value.Valid() {
		return p.evaluateExpression(node.value, actuals, refs)
	}
	condition, ok := p.evaluateExpression(node.condition, actuals, refs)
	if !ok || !condition.Constant() {
		return pkvalue.Unknown(), false
	}
	if condition.Min != 0 {
		return p.evaluate(node.whenTrue, actuals, refs)
	}
	return p.evaluate(node.whenFalse, actuals, refs)
}

func (p *branchReturnProgram) evaluateExpression(expression syntax.Ref, actuals []pkvalue.Value, refs map[int]map[string]pkvalue.Value) (pkvalue.Value, bool) {
	if !expression.Valid() {
		return pkvalue.Unknown(), false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return pkvalue.Constant(node.Value), true
	case syntax.Identifier:
		index := branchParameterIndex(p.parameters, expression.Symbol(), p.refParameters, p.policy)
		if index < 0 || index >= len(actuals) {
			return pkvalue.Unknown(), false
		}
		return actuals[index], true
	case syntax.Array:
		if index, ok := branchRefFormalIndex(expression, p.parameters, p.refParameters, p.refDimensions, p.policy); ok {
			if refs == nil || index < 0 {
				return pkvalue.Unknown(), false
			}
			var suffix strings.Builder
			for offset := range int(node.Count) {
				coordinate, ok := p.evaluateExpression(expression.Arg(offset), actuals, nil)
				if !ok || !coordinate.Constant() || coordinate.Kind != pkvalue.IntegerValue || coordinate.Min < 0 {
					return pkvalue.Unknown(), false
				}
				suffix.WriteByte(':')
				suffix.WriteString(strconv.Itoa(coordinate.Min))
			}
			value, ok := refs[index][suffix.String()]
			return value, ok && value.Constant()
		}
		target, _ := p.policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		for offset := range int(node.Count) {
			child := expression.Arg(offset).Node()
			if child.Kind != syntax.Integer || child.Value < 0 {
				return pkvalue.Unknown(), false
			}
			target += ":" + strconv.Itoa(child.Value)
		}
		if index := branchScalarFormalIndex(target, p.parameters, p.refParameters, p.policy); index >= 0 && index < len(actuals) {
			return actuals[index], true
		}
		return pkvalue.Unknown(), false
	case syntax.Unary:
		value, ok := p.evaluateExpression(expression.Child(node.Left), actuals, refs)
		return branchUnary(expression.Symbol(), value, ok)
	case syntax.Binary:
		left, ok := p.evaluateExpression(expression.Child(node.Left), actuals, refs)
		if !ok {
			return pkvalue.Unknown(), false
		}
		if value, done := syntax.ShortCircuit(expression.Symbol(), left); done {
			return value, true
		}
		right, ok := p.evaluateExpression(expression.Child(node.Right), actuals, refs)
		if !ok {
			return pkvalue.Unknown(), false
		}
		return branchBinary(expression.Symbol(), left, right)
	case syntax.Conditional:
		condition, ok := p.evaluateExpression(expression.Child(node.Left), actuals, refs)
		if !ok || !condition.Constant() {
			return pkvalue.Unknown(), false
		}
		if condition.Min != 0 {
			return p.evaluateExpression(expression.Child(node.Right), actuals, refs)
		}
		return p.evaluateExpression(expression.Child(node.Third), actuals, refs)
	default:
		return pkvalue.Unknown(), false
	}
}

func branchParameterIndex(parameters []string, name string, refs []bool, policies ...pkpolicy.NamePolicy) int {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	name, _ = policy.Normalize(pkpolicy.NameVariables, name)
	for index, parameter := range parameters {
		parameter, _ = policy.Normalize(pkpolicy.NameVariables, parameter)
		if index < len(refs) && refs[index] {
			continue
		}
		if name == parameter {
			return index
		}
		if strings.HasSuffix(parameter, ":0") && name == strings.TrimSuffix(parameter, ":0") {
			return index
		}
	}
	return -1
}

func branchRefArithmeticLeaf(expression syntax.Ref, parameters []string, refs []bool, dimensions [][]int) (syntax.Ref, bool, bool) {
	if !expression.Valid() {
		return syntax.Ref{}, false, false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.Identifier:
		return syntax.Ref{}, false, true
	case syntax.Array:
		if _, ref := branchRefFormalIndex(expression, parameters, refs, dimensions); ref {
			return expression, true, true
		}
		return syntax.Ref{}, false, true
	case syntax.Unary:
		if expression.Symbol() != "+" && expression.Symbol() != "-" {
			return syntax.Ref{}, false, false
		}
		return branchRefArithmeticLeaf(expression.Child(node.Left), parameters, refs, dimensions)
	case syntax.Binary:
		if expression.Symbol() != "+" && expression.Symbol() != "-" && expression.Symbol() != "*" {
			return syntax.Ref{}, false, false
		}
		left, leftFound, leftOK := branchRefArithmeticLeaf(expression.Child(node.Left), parameters, refs, dimensions)
		right, rightFound, rightOK := branchRefArithmeticLeaf(expression.Child(node.Right), parameters, refs, dimensions)
		if !leftOK || !rightOK || leftFound && rightFound {
			return syntax.Ref{}, false, false
		}
		if leftFound {
			return left, true, true
		}
		return right, rightFound, true
	default:
		return syntax.Ref{}, false, false
	}
}

type BranchSourceNode struct {
	Source  string
	Command string
	Operand string
}

type BranchSource struct {
	Name          string
	NamePolicy    pkpolicy.NamePolicy
	SyntaxPolicy  pkpolicy.SyntaxPolicy
	Profile       pkvalue.EngineProfile
	Evidence      ParameterizedGateEvidence
	Parameters    []string
	RefParameters []bool
	RefDimensions [][]int
	Defaults      []pkvalue.Value
	DefaultKnown  []bool
	Nodes         []BranchSourceNode
}

func (s BranchSource) AuthorizationInput(identity, sourceSHA256 string) summaryauth.GateAuthorizationInput {
	data, _ := json.Marshal(s)
	digest := sha256.Sum256(data)
	return summaryauth.GateAuthorizationInput{Name: s.Name, Identity: identity, SourceSHA256: sourceSHA256, PolicyRevision: s.NamePolicy.Revision(), SyntaxRevision: s.SyntaxPolicy.Revision(), Profile: uint8(s.Profile), Fingerprint: hex.EncodeToString(digest[:])}
}

func CompileBranchReturn(s BranchSource, authorization summaryauth.GateAuthorization, identity, sourceSHA256 string) BranchReturnGate {
	if !authorization.Matches(s.AuthorizationInput(identity, sourceSHA256)) {
		return BranchReturnGate{}
	}
	p := &branchReturnProgram{arena: syntax.NewArena(), name: s.Name, policy: s.NamePolicy, syntax: s.SyntaxPolicy, profile: s.Profile,
		parameters: append([]string(nil), s.Parameters...), refParameters: append([]bool(nil), s.RefParameters...), defaults: append([]pkvalue.Value(nil), s.Defaults...), defaultKnown: append([]bool(nil), s.DefaultKnown...)}
	p.refDimensions = make([][]int, len(s.RefDimensions))
	for i := range s.RefDimensions {
		p.refDimensions[i] = append([]int(nil), s.RefDimensions[i]...)
	}
	parser := branchReturnParser{function: s, program: p}
	root, ok := parser.parse()
	if !ok {
		return BranchReturnGate{}
	}
	p.root = root
	ev := s.Evidence
	ev.Helpers = append([]ParameterizedGateHelperEvidence(nil), ev.Helpers...)
	return BranchReturnGate{name: s.Name, evidence: ev, program: p}
}

func branchCommand(n BranchSourceNode) (string, string) { return n.Command, n.Operand }

func (g BranchReturnGate) NormalizeActuals(actuals []pkvalue.Value) ([]pkvalue.Value, bool) {
	if g.name == "" || g.program == nil {
		return nil, false
	}
	return g.program.normalizeActuals(actuals)
}

func (g BranchReturnGate) RefIndex() int {
	if g.name == "" || g.program == nil {
		return -1
	}
	for i, ref := range g.program.refParameters {
		if ref {
			return i
		}
	}
	return -1
}

func writeBranchHashValue(h *evidence.Digest, v pkvalue.Value) {
	h.WriteUint64(uint64(v.Kind))
	h.WriteUint64(uint64(int64(v.Min)))
	h.WriteUint64(uint64(int64(v.Max)))
	h.WriteString(v.Text)
}

func branchUnary(op string, v pkvalue.Value, valid bool) (pkvalue.Value, bool) {
	if !valid {
		return pkvalue.Unknown(), false
	}
	result := pkvalue.Unary(op, v)
	return result, result.Tracked()
}
func branchBinary(op string, l, r pkvalue.Value) (pkvalue.Value, bool) {
	if (op == "/" || op == "%") && (r.Min == 0 || l.Min == -int(^uint(0)>>1)-1 && r.Min == -1) {
		return pkvalue.Unknown(), false
	}
	result := pkvalue.Binary(op, l, r)
	return result, result.Tracked()
}

func branchRefIndexFormalOffset(expression syntax.Ref, parameters []string, refs []bool, policies ...pkpolicy.NamePolicy) (int, int, bool) {
	names := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		names = policies[0]
	}
	slot := func(ref syntax.Ref) (int, bool) {
		if !ref.Valid() {
			return -1, false
		}
		target, ok := names.Normalize(pkpolicy.NameVariables, ref.Symbol())
		if !ok || target == "" {
			return -1, false
		}
		n := ref.Node()
		switch n.Kind {
		case syntax.Identifier:
		case syntax.Array:
			if n.Count != 1 || ref.Arg(0).Node().Kind != syntax.Integer || ref.Arg(0).Node().Value < 0 {
				return -1, false
			}
			target += ":" + strconv.Itoa(ref.Arg(0).Node().Value)
		default:
			return -1, false
		}
		i := parameterIndex(parameters, target, names)
		return i, i >= 0 && i < len(refs) && !refs[i]
	}
	if !expression.Valid() {
		return -1, 0, false
	}
	if i, ok := slot(expression); ok {
		return i, 0, true
	}
	n := expression.Node()
	if n.Kind != syntax.Binary || expression.Symbol() != "+" && expression.Symbol() != "-" {
		return -1, 0, false
	}
	left, right := expression.Child(n.Left), expression.Child(n.Right)
	constant := func(r syntax.Ref) (int, bool) {
		v, state := syntax.EvaluateConstant(r, nil, names)
		return v.Min, state == syntax.ConstantKnown && v.Constant() && v.Kind == pkvalue.IntegerValue
	}
	if i, ok := slot(left); ok {
		offset, ok := constant(right)
		if !ok {
			return -1, 0, false
		}
		if expression.Symbol() == "-" {
			if offset == -int(^uint(0)>>1)-1 {
				return -1, 0, false
			}
			offset = -offset
		}
		return i, offset, true
	}
	if expression.Symbol() == "+" {
		if i, ok := slot(right); ok {
			v, ok := constant(left)
			return i, v, ok
		}
	}
	return -1, 0, false
}

func (g BranchReturnGate) SelectedRef(actuals []pkvalue.Value) (int, string, bool) {
	if g.name == "" || g.program == nil {
		return -1, "", false
	}
	p := g.program
	var ok bool
	actuals, ok = p.normalizeActuals(actuals)
	if !ok {
		return -1, "", false
	}
	node := p.root
	for node != nil && node.condition.Valid() {
		condition, ok := p.evaluateExpression(node.condition, actuals, nil)
		if !ok || !condition.Constant() || condition.Kind != pkvalue.IntegerValue {
			return -1, "", false
		}
		if condition.Min != 0 {
			node = node.whenTrue
		} else {
			node = node.whenFalse
		}
	}
	if node == nil || !node.value.Valid() {
		return -1, "", false
	}
	leaf, found, valid := branchRefArithmeticLeaf(node.value, p.parameters, p.refParameters, p.refDimensions)
	if !valid {
		return -1, "", false
	}
	if !found {
		return -1, "", true
	}
	parameter, ref := branchRefFormalIndex(leaf, p.parameters, p.refParameters, p.refDimensions)
	if !ref {
		return -1, "", false
	}
	var suffix strings.Builder
	for index := range int(leaf.Node().Count) {
		value, ok := p.evaluateExpression(leaf.Arg(index), actuals, nil)
		if !ok || !value.Constant() || value.Kind != pkvalue.IntegerValue || value.Min < 0 {
			return -1, "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value.Min))
	}
	return parameter, suffix.String(), true
}

func (g BranchReturnGate) Projection() evidence.BranchReturnProjection {
	if g.name == "" || g.program == nil || g.program.root == nil {
		return evidence.BranchReturnProjection{}
	}
	return evidence.BranchReturnProjection{Name: g.name, Root: branchNodeProjection(g.program.root)}
}
func branchNodeProjection(node *branchReturnNode) *evidence.BranchReturnNodeProjection {
	if node == nil {
		return nil
	}
	return &evidence.BranchReturnNodeProjection{Condition: branchExpressionProjection(node.condition), Value: branchExpressionProjection(node.value), WhenTrue: branchNodeProjection(node.whenTrue), WhenFalse: branchNodeProjection(node.whenFalse)}
}
func branchExpressionProjection(expression syntax.Ref) *evidence.BranchExpressionProjection {
	if !expression.Valid() {
		return nil
	}
	node := expression.Node()
	result := &evidence.BranchExpressionProjection{Kind: uint8(node.Kind), Symbol: expression.Symbol(), Value: node.Value, Left: branchExpressionProjection(expression.Child(node.Left)), Right: branchExpressionProjection(expression.Child(node.Right)), Third: branchExpressionProjection(expression.Child(node.Third))}
	for i := range int(node.Count) {
		result.Arguments = append(result.Arguments, branchExpressionProjection(expression.Arg(i)))
	}
	return result
}
