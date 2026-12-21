package lineage

import (
	"strconv"
	"strings"
	"unicode"
)

const resourceStatePrefix = "$STATE:"

// ResourceFactLineageWitness proves a resource state at a CFG node. Unlike
// ordinary runtime lineage, resource existence predicates may establish a
// state on the edge selected by an IF.
type ResourceFactLineageWitness struct {
	CFG         CFGCertificate
	Node        int
	Fact        string
	Value       Value
	Transitions []ResourceFactTransition
	Edges       []ResourceFactEdgeTransition
}

type ResourceFactTransition struct {
	Node             int
	Preserve         bool
	Witness          ResourceStateWitness
	PreserveResource *ResourceStateWitness
	Call             *RuntimeFactCallWitness
	PreserveCall     *RuntimeFactCallPreserveWitness
}

type ResourceFactEdgeTransition struct {
	From, To int
	Source   string
	Family   string
	Key      string
	Value    Value
}

// ResourceSourcePreservesFamily reports whether one source statement is
// authenticated to leave a resource family unchanged. The check binds builtin
// names to the active identifier policy and verifier contracts; unknown calls
// remain rejected.
func ResourceSourcePreservesFamily(source, family string, policy NamePolicy, syntax SyntaxPolicy, authority *CFGAuthority, profiles ...EngineProfile) bool {
	return resourceFactPreservesSourceWithPolicy(source, family, policy, syntax, authority, profiles...)
}

// VerifyResourceFactLineage rebuilds a conservative source CFG and proves all
// incoming paths. Caller supplied conditions, edges, and effects are claims;
// only source text and literal resource contracts are authenticated here.
func VerifyResourceFactLineage(w ResourceFactLineageWitness) bool {
	if w.CFG.Authority != nil && !w.CFG.Authority.Valid() {
		return false
	}
	family, key, ok := resourceFactParts(w.Fact, w.CFG.Profile)
	if !ok || !w.Value.Constant() || w.Node < 0 || w.Node >= len(w.CFG.Nodes) {
		return false
	}
	if !resourceFactValue(w.Value) || len(w.CFG.Nodes) == 0 {
		return false
	}
	certificate := runtimeFactConservativeCFG(w.CFG)
	nodes := certificate.Nodes
	compiled := Compile(certificate)
	if compiled == nil {
		return false
	}
	reachable := compiled.Reachable(nil)
	if w.Node >= len(reachable) || !reachable[w.Node] {
		return false
	}
	transitions, ok := resourceFactTransitions(w.Transitions, family, key, nodes, w.CFG)
	if !ok {
		return false
	}
	edges, ok := resourceFactEdges(w.Edges, family, key, nodes, compiled, certificate)
	if !ok {
		return false
	}
	verifier := resourceFactLineageVerifier{
		compiled: compiled, nodes: nodes, reachable: reachable,
		transitions: transitions, edges: edges,
		family: family, key: key,
		profile: certificate.Profile,
		policy:  certificate.NamePolicy, syntax: certificate.SyntaxPolicy, authority: certificate.Authority,
		visiting: make(map[resourceFactLineageKey]bool),
		verified: make(map[resourceFactLineageKey]bool),
	}
	return verifier.entry(w.Node, w.Value)
}

type resourceFactLineageVerifier struct {
	compiled    *CompiledCFG
	nodes       []Node
	reachable   []bool
	transitions map[int]ResourceFactTransition
	edges       map[resourceFactEdge]ResourceFactEdgeTransition
	family      string
	key         string
	profile     EngineProfile
	policy      NamePolicy
	syntax      SyntaxPolicy
	authority   *CFGAuthority
	visiting    map[resourceFactLineageKey]bool
	verified    map[resourceFactLineageKey]bool
	reverse     *cfgPredecessorIndex
}

type resourceFactLineageKey struct {
	node  int
	value Value
}

type resourceFactEdge struct{ from, to int }

func (v *resourceFactLineageVerifier) entry(node int, value Value) bool {
	if node < 0 || node >= len(v.reachable) || !v.reachable[node] || !resourceFactValue(value) {
		return false
	}
	key := resourceFactLineageKey{node: node, value: value}
	if v.verified[key] {
		return true
	}
	if v.visiting[key] {
		return false
	}
	v.visiting[key] = true
	defer delete(v.visiting, key)
	predecessors := v.predecessors(node)
	if len(predecessors) == 0 {
		return false
	}
	for _, raw := range predecessors {
		if !v.output(int(raw), node, value) {
			return false
		}
	}
	v.verified[key] = true
	return true
}

func (v *resourceFactLineageVerifier) predecessors(node int) []uint32 {
	if v.reverse == nil {
		v.reverse = &cfgPredecessorIndex{}
	}
	return v.reverse.list(v.compiled, node, v.reachable)
}

func (v *resourceFactLineageVerifier) output(from, to int, value Value) bool {
	if edge, ok := v.edges[resourceFactEdge{from: from, to: to}]; ok {
		return edge.Value == value
	}
	transition, ok := v.transitions[from]
	if !ok {
		return false
	}
	if transition.Preserve {
		return resourceFactPreservesSourceWithPolicy(v.nodes[from].Source, v.family, v.policy, v.syntax, v.authority, v.profile) && v.entry(from, value)
	}
	if transition.PreserveResource != nil {
		witness := *transition.PreserveResource
		return strings.TrimSpace(witness.Source) == strings.TrimSpace(v.nodes[from].Source) &&
			(witness.Family != v.family || witness.Key != v.key) && VerifyResourceState(witness) &&
			v.entry(from, value)
	}
	if transition.Call != nil {
		call := *transition.Call
		return strings.TrimSpace(call.Site.Source) == strings.TrimSpace(v.nodes[from].Source) &&
			canonicalRuntimeFactLineage(call.Fact) == canonicalResourceFact(v.family, v.key, v.profile) &&
			call.Value == value && VerifyRuntimeFactCall(call)
	}
	if transition.PreserveCall != nil {
		call := *transition.PreserveCall
		return strings.TrimSpace(call.Site.Source) == strings.TrimSpace(v.nodes[from].Source) &&
			VerifyRuntimeFactCallPreservation(call) && v.entry(from, value)
	}
	witness := transition.Witness
	return strings.TrimSpace(witness.Source) == strings.TrimSpace(v.nodes[from].Source) && witness.Value == value && VerifyResourceState(witness)
}

func resourceFactTransitions(source []ResourceFactTransition, family, key string, nodes []Node, context CFGCertificate) (map[int]ResourceFactTransition, bool) {
	result := make(map[int]ResourceFactTransition, len(source))
	for _, transition := range source {
		if transition.Node < 0 || transition.Node >= len(nodes) || result[transition.Node].variantCount() != 0 ||
			!validResourceFactTransition(transition, family, key, nodes[transition.Node].Source, context) {
			return nil, false
		}
		result[transition.Node] = transition
	}
	return result, true
}

func (t ResourceFactTransition) variantCount() int {
	count := boolInt(t.Preserve)
	count += boolInt(t.Witness.Source != "" || t.Witness.Family != "" || t.Witness.Key != "" || t.Witness.Value.Tracked())
	count += boolInt(t.Call != nil) + boolInt(t.PreserveResource != nil) + boolInt(t.PreserveCall != nil)
	return count
}

func validResourceFactTransition(transition ResourceFactTransition, family, key, source string, context CFGCertificate) bool {
	if transition.variantCount() != 1 {
		return false
	}
	source = strings.TrimSpace(source)
	switch {
	case transition.Preserve:
		return true
	case transition.Witness.Source != "":
		return resourceProofContextCompatible(context, transition.Witness.Engine, transition.Witness.NamePolicy, transition.Witness.SyntaxPolicy, transition.Witness.Authority) &&
			strings.TrimSpace(transition.Witness.Source) == source && transition.Witness.Family == family &&
			transition.Witness.Key == key && resourceFactValue(transition.Witness.Value)
	case transition.PreserveResource != nil:
		witness := transition.PreserveResource
		return resourceProofContextCompatible(context, witness.Engine, witness.NamePolicy, witness.SyntaxPolicy, witness.Authority) &&
			strings.TrimSpace(witness.Source) == source && resourceFactValue(witness.Value) &&
			resourceFamilyPreservesFact(witness.Family, family, witness.Key, key)
	case transition.Call != nil:
		return runtimeFactCallContextCompatible(transition.Call.Site, context) &&
			canonicalRuntimeFactLineage(transition.Call.Fact) == canonicalResourceFact(family, key, context.Profile) &&
			resourceFactValue(transition.Call.Value)
	case transition.PreserveCall != nil:
		return runtimeFactCallContextCompatible(transition.PreserveCall.Site, context) &&
			canonicalRuntimeFactLineage(transition.PreserveCall.Fact) == canonicalResourceFact(family, key, context.Profile)
	default:
		return false
	}
}

func resourceFactEdges(source []ResourceFactEdgeTransition, family, key string, nodes []Node, compiled *CompiledCFG, certificate CFGCertificate) (map[resourceFactEdge]ResourceFactEdgeTransition, bool) {
	result := make(map[resourceFactEdge]ResourceFactEdgeTransition, len(source))
	for _, edge := range source {
		identity := resourceFactEdge{from: edge.From, to: edge.To}
		if _, exists := result[identity]; exists || !validResourceFactEdge(edge, family, key, nodes, compiled, certificate) {
			return nil, false
		}
		result[identity] = edge
	}
	return result, true
}

func validResourceFactEdge(edge ResourceFactEdgeTransition, family, key string, nodes []Node, compiled *CompiledCFG, certificate CFGCertificate) bool {
	if edge.From < 0 || edge.From >= len(nodes) || edge.To < 0 || edge.To >= len(nodes) ||
		!resourceFactValue(edge.Value) || !compiledHasEdge(compiled, edge.From, edge.To) {
		return false
	}
	if strings.TrimSpace(edge.Source) != strings.TrimSpace(nodes[edge.From].Source) || edge.Family != family || edge.Key != key {
		return false
	}
	present, conditionFamily, conditionKey, ok := resourceExistenceConditionWithPolicy(nodes[edge.From].Source, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Authority, certificate.Profile)
	if !ok || conditionFamily != family || conditionKey != key {
		return false
	}
	branchValue, ok := resourceConditionBranchValue(nodes, edge.From, edge.To, compiled)
	return ok && edge.Value == Constant(boolInt(present == branchValue))
}

func resourceFactValue(value Value) bool { return value == Constant(0) || value == Constant(1) }

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func resourceFactParts(fact string, profiles ...EngineProfile) (family, key string, ok bool) {
	fact = strings.TrimLeftFunc(fact, unicode.IsSpace)
	if !strings.HasPrefix(strings.ToUpper(fact), resourceStatePrefix) {
		return "", "", false
	}
	parts := strings.SplitN(fact[len(resourceStatePrefix):], ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", "", false
	}
	switch strings.ToUpper(parts[0]) {
	case "MAP":
		family = "map"
	case "XML":
		family = "xml"
	case "DT", "DATATABLE":
		family = "datatable"
	case "GRAPHICS":
		family = "graphics"
	case "SPRITE":
		family = "sprite"
	default:
		return "", "", false
	}
	key = parts[1]
	if family == "sprite" {
		profile := EngineCommon
		if len(profiles) != 0 {
			profile = profiles[0]
		}
		key, ok = SpriteResourceKey(key, profile)
		if !ok {
			return "", "", false
		}
	}
	return family, key, true
}

func canonicalResourceFact(family, key string, profiles ...EngineProfile) string {
	names := map[string]string{"map": "MAP", "xml": "XML", "datatable": "DT", "graphics": "GRAPHICS", "sprite": "SPRITE"}
	name, ok := names[family]
	if !ok || key == "" {
		return ""
	}
	if family == "sprite" {
		profile := EngineCommon
		if len(profiles) != 0 {
			profile = profiles[0]
		}
		var valid bool
		key, valid = SpriteResourceKey(key, profile)
		if !valid {
			return ""
		}
	}
	return resourceStatePrefix + name + ":" + key
}

func resourceExistenceConditionWithPolicy(source string, policy NamePolicy, syntax SyntaxPolicy, authority *CFGAuthority, profiles ...EngineProfile) (bool, string, string, bool) {
	if authority != nil && !authority.SyntaxMatches(syntax) {
		return false, "", "", false
	}
	command, operand := sourceCommandWithPolicy(strings.TrimSpace(source), syntax)
	if command != "IF" && command != "ELSEIF" && command != "SIF" {
		return false, "", "", false
	}
	var present bool
	var family, factKey string
	ok := withSourceExpressionNamePolicy(operand, policy, syntax, func(expression summaryExprRef) bool {
		negated := false
		node := expression.node()
		if node.kind == sourceUnary && expression.symbol() == "!" {
			negated = true
			expression = expression.child(node.left)
			node = expression.node()
		}
		if node.kind != sourceCall || node.count != 1 {
			return false
		}
		canonical, exists := resourceBuiltinName(expression.symbol(), policy, authority)
		contract, contractOK := verifierMethodContractAnyRuntime(canonical, int(node.count))
		if !exists || !contractOK || contract.Transfer != "resource-exist" {
			return false
		}
		argument := expression.arg(0)
		resourceKey, exact := resourceWitnessExpressionKey(contract.ResourceFamily, argument, profiles...)
		if !exact {
			return false
		}
		family, factKey = contract.ResourceFamily, resourceKey
		present = !negated
		return true
	})
	return present, family, factKey, ok
}

func resourceWitnessExpressionKey(family string, expression summaryExprRef, profiles ...EngineProfile) (string, bool) {
	if !expression.valid() {
		return "", false
	}
	switch family {
	case "map", "datatable":
		if expression.node().kind != sourceString {
			return "", false
		}
		return expression.symbol(), true
	case "sprite":
		if expression.node().kind != sourceString {
			return "", false
		}
		profile := EngineCommon
		if len(profiles) != 0 {
			profile = profiles[0]
		}
		return SpriteResourceKey(expression.symbol(), profile)
	case "graphics":
		if len(profiles) != 1 || profiles[0] != EngineEmueraEM || expression.node().kind != sourceInteger {
			return "", false
		}
		return resourceIntegerWitnessKey(expression)
	case "xml":
		if expression.node().kind == sourceString {
			return expression.symbol(), true
		}
		return resourceIntegerWitnessKey(expression)
	default:
		return "", false
	}
}

func resourceIntegerWitnessKey(expression summaryExprRef) (string, bool) {
	if !expression.valid() {
		return "", false
	}
	node := expression.node()
	if node.kind == sourceInteger {
		return strconv.Itoa(node.value), true
	}
	if node.kind == sourceUnary && (expression.symbol() == "+" || expression.symbol() == "-") {
		value, ok := resourceIntegerWitnessKey(expression.child(node.left))
		if !ok {
			return "", false
		}
		if expression.symbol() == "-" {
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed == -parsed && parsed != 0 {
				return "", false
			}
			return strconv.Itoa(-parsed), true
		}
		return value, true
	}
	return "", false
}

func resourceConditionBranchValue(nodes []Node, from, to int, compiled *CompiledCFG) (bool, bool) {
	command, _ := sourceCommand(strings.TrimSpace(nodes[from].Source))
	if command == "SIF" {
		if !compiledHasEdge(compiled, from, to) {
			return false, false
		}
		return to != from+1, true
	}
	trueTarget, falseTarget, ok := resourceBranchTargets(nodes, from)
	if !ok || !compiledHasEdge(compiled, from, to) {
		return false, false
	}
	if to == trueTarget {
		return true, true
	}
	if to == falseTarget {
		return false, true
	}
	return false, false
}

func resourceBranchTargets(nodes []Node, at int) (trueTarget, falseTarget int, ok bool) {
	if at < 0 || at >= len(nodes) {
		return 0, 0, false
	}
	command, _ := sourceCommand(strings.TrimSpace(nodes[at].Source))
	if command == "SIF" {
		if at+1 >= len(nodes) {
			return 0, 0, false
		}
		return at + 1, at + 2, at+2 < len(nodes)
	}
	if command != "IF" && command != "ELSEIF" {
		return 0, 0, false
	}
	boundary, end := scanResourceBranchTargets(nodes, at)
	if end < 0 {
		return 0, 0, false
	}
	bodyEnd := end
	if boundary >= 0 {
		bodyEnd = boundary
	}
	after := end + 1
	if boundary >= 0 {
		command, _ := sourceCommand(strings.TrimSpace(nodes[boundary].Source))
		if command == "ELSE" {
			return branchTarget(at, bodyEnd, after), boundary + 1, true
		}
		return branchTarget(at, bodyEnd, after), boundary, true
	}
	return branchTarget(at, bodyEnd, after), end, true
}

func scanResourceBranchTargets(nodes []Node, at int) (boundary, end int) {
	depth, boundary, end := 0, -1, -1
	for index := at + 1; index < len(nodes); index++ {
		command, _ := sourceCommand(strings.TrimSpace(nodes[index].Source))
		switch command {
		case "IF":
			depth++
		case "ENDIF":
			if depth == 0 {
				return boundary, index
			}
			depth--
		case "ELSEIF", "ELSE":
			if depth == 0 && boundary < 0 {
				boundary = index
			}
		}
	}
	return boundary, end
}

func branchTarget(branch, bodyEnd, after int) int {
	if branch+1 == bodyEnd {
		return after
	}
	return branch + 1
}

func resourceFactPreservesSourceWithPolicy(source, factFamily string, policy NamePolicy, syntax SyntaxPolicy, authority *CFGAuthority, profiles ...EngineProfile) bool {
	source = strings.TrimSpace(source)
	if resourceMetadataLine(source) {
		return true
	}
	command, operand := sourceCommandWithPolicy(source, syntax)
	if command == "CALL" || command == "TRYCALL" || command == "TRYCCALL" || command == "JUMP" {
		return false
	}
	if command == "IF" || command == "ELSEIF" || command == "SIF" {
		if _, _, _, ok := resourceExistenceConditionWithPolicy(source, policy, syntax, authority, profiles...); ok {
			return true
		}
		return resourceCallsPreserveWithPolicy(operand, factFamily, policy, syntax, authority, profiles...)
	}
	if len(sourceCallNames(source)) > 0 {
		return resourceCallsPreserveWithPolicy(source, factFamily, policy, syntax, authority, profiles...)
	}
	if _, _, operator, assignment := summarySourceAssignmentParts(source); assignment {
		return resourceCallsPreserveWithPolicy(operand, factFamily, policy, syntax, authority, profiles...) && operator != "?="
	}
	if contract, ok := verifierCommandMetadata(command); ok {
		if resourceOperationPreservesExistence(command, factFamily) {
			return resourceCallsPreserveWithPolicy(operand, factFamily, policy, syntax, authority, profiles...)
		}
		return !resourceContractMutatesFamily(contract, factFamily)
	}
	return false
}

func resourceMetadataLine(source string) bool {
	return source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") ||
		strings.HasPrefix(source, "$") || strings.HasPrefix(source, "#")
}

func resourceCallsPreserveWithPolicy(source, factFamily string, policy NamePolicy, syntax SyntaxPolicy, authority *CFGAuthority, _ ...EngineProfile) bool {
	for _, name := range sourceCallNamesRaw(source) {
		canonical, builtin := verifierBuiltinName(name, policy, authority)
		if !builtin {
			return false
		}
		contract, ok := verifierMethodMetadata(canonical)
		if !ok || contract.Disposition != "modeled" || contract.Transfer == "variable-write" ||
			runtimeEvaluatesSource(canonical, contract) || resourceContractMutatesFamily(contract, factFamily) && !resourceOperationPreservesExistence(canonical, factFamily) {
			return false
		}
	}
	return !strings.Contains(strings.ToUpper(source), "CALL ")
}

func resourceOperationPreservesExistence(name, family string) bool {
	switch family {
	case "map":
		switch name {
		case "MAP_EXIST", "MAP_GET", "MAP_HAS", "MAP_SIZE", "MAP_SET", "MAP_REMOVE", "MAP_CLEAR", "MAP_GETKEYS", "MAP_TOXML":
			return true
		}
	case "xml":
		switch name {
		case "XML_EXIST", "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
			return true
		}
	}
	return false
}

func resourceContractMutatesFamily(contract Contract, factFamily string) bool {
	if contract.Effect == factFamily {
		return true
	}
	if contract.ResourceFamily == factFamily && (contract.Transfer == "resource-create" || contract.Transfer == "resource-release") {
		return true
	}
	return factFamily == "sprite" && contract.ResourceFamily == "graphics" &&
		(contract.Transfer == "resource-create" || contract.Transfer == "resource-release")
}

func resourceFamilyPreservesFact(sourceFamily, targetFamily, sourceKey, targetKey string) bool {
	if targetFamily == "sprite" && sourceFamily == "graphics" {
		return false
	}
	return sourceFamily != targetFamily || sourceKey != targetKey
}
