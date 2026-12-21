package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const resourceStateFactPrefix = "$STATE:"

type runtimeResourceMutation struct {
	family  contracts.BuiltinResourceFamily
	key     string
	source  string
	literal bool
}

func (v runtimeFactLineageVerifier) VerifyResourceOrigin(at int, fact string, value flowvalue.Value) bool {
	if key, ok := spriteAnimeResourceFact(fact); ok {
		return v.VerifySpriteAnimeOrigin(at, key, value)
	}
	family, key, ok := runtimeResourceFact(fact)
	if !ok || !value.IsConstant() {
		return false
	}
	if v.ResourceOriginNeedsKernel(at, family, fact) {
		return v.VerifyResourceOriginKernel(at, family, key, fact, value)
	}
	for index := at - 1; index >= 0; index-- {
		result := v.VerifyResourceOriginNode(index, v.nodes[index], family, key, fact, value)
		switch result {
		case runtimeOriginContinues:
			continue
		case runtimeOriginAccepted:
			return true
		case runtimeOriginRejected:
			return false
		}
	}
	base, found := flowvalue.AbstractLookup(v.initial, fact)
	return found && flowvalue.SameProofValue(base, value)
}

func spriteAnimeResourceFact(fact string) (string, bool) {
	const prefix = "$STATE:SPRITEANIME:"
	if !strings.HasPrefix(fact, prefix) || len(fact) == len(prefix) {
		return "", false
	}
	return strings.TrimPrefix(fact, prefix), true
}

func (v runtimeFactLineageVerifier) VerifySpriteAnimeOrigin(at int, resourceKey string, value flowvalue.Value) bool {
	if !value.IsConstant() || value.Min != 1 {
		return false
	}
	for index := at - 1; index >= 0; index-- {
		mutation, found := v.ResourceMutation(index, v.nodes[index])
		if !found || mutation.family != contracts.BuiltinResourceSprite || mutation.key != "$STATE:SPRITE:"+resourceKey {
			continue
		}
		if !mutation.literal || flowir.Key(resourceMutationCommand(v.nodes[index])) != "SPRITEANIMECREATE" {
			return false
		}
		if !v.VerifyResourceOriginKernel(index, contracts.BuiltinResourceSprite, resourceKey, "$STATE:SPRITE:"+resourceKey, flowvalue.Constant(0)) {
			return false
		}
		witness := pklineage.ResourceStateWitness{
			Source: mutation.source, Engine: v.ResourceProfile(), NamePolicy: v.ResourceNamePolicy(), SyntaxPolicy: v.ResourceSyntaxPolicy(), Authority: v.ResourceAuthority().FunctionAvailability(), Family: "sprite", Key: resourceKey, Value: flowcertificate.KernelProofValue(value),
		}
		return pklineage.VerifyResourceState(witness)
	}
	return false
}

func (v runtimeFactLineageVerifier) ResourceOriginNeedsKernel(at int, family contracts.BuiltinResourceFamily, fact string) bool {
	state := resourceOriginScan{}
	for index := at - 1; index >= 0; index-- {
		if result, done := state.Inspect(v, index, v.nodes[index], family, fact); done {
			return result
		}
	}
	return false
}

type resourceOriginScan struct {
	depth          int
	crossedControl bool
}

func (s *resourceOriginScan) Inspect(
	v runtimeFactLineageVerifier,
	index int,
	node flowcfg.Node,
	family contracts.BuiltinResourceFamily,
	fact string,
) (bool, bool) {
	if resourceConditionUsesFamily(node, family, v.ResourceProfile()) {
		return true, true
	}
	mutation, found := v.ResourceMutation(index, node)
	if mutation.family != contracts.BuiltinResourceNone {
		matched, result := resourceMutationNeedsKernel(mutation, family, fact, s.crossedControl || s.depth > 0)
		return result, matched
	}
	if !found && (s.depth > 0 && runtimeFactOriginBarrier(node) || resourceCommandMutatesFamily(node, family)) {
		return true, true
	}
	return s.InspectControl(node.Command())
}

func (s *resourceOriginScan) InspectControl(command string) (bool, bool) {
	switch command {
	case "ENDIF", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP":
		s.depth++
		s.crossedControl = true
	case "IF", "FOR", "REPEAT", "WHILE", "DO":
		if s.depth > 0 {
			s.depth--
		}
	case "GOTO", "JUMP":
		return true, true
	}
	return false, false
}

func resourceConditionUsesFamily(node flowcfg.Node, family contracts.BuiltinResourceFamily, profiles ...pkvalue.EngineProfile) bool {
	profile := pkvalue.EngineCommon
	if len(profiles) != 0 {
		profile = profiles[0]
	}
	_, current, _, ok := resourceExistenceConditionFactWithProfile(node, profile)
	return ok && current == family
}

func resourceMutationNeedsKernel(
	mutation runtimeResourceMutation,
	family contracts.BuiltinResourceFamily,
	fact string,
	crossedControl bool,
) (bool, bool) {
	if mutation.family != family {
		return false, false
	}
	if !mutation.literal {
		return true, true
	}
	if mutation.key == fact {
		return true, crossedControl
	}
	return false, false
}

func resourceCommandMutatesFamily(node flowcfg.Node, family contracts.BuiltinResourceFamily) bool {
	if flowir.Key(resourceMutationCommand(node)) == "SPRITEDISPOSEALL" {
		return family == contracts.BuiltinResourceSprite
	}
	current, operation := floweval.ResourceOperation(resourceMutationCommand(node))
	return current == family && operation != contracts.BuiltinResourceOperationNone
}

func (v runtimeFactLineageVerifier) VerifyResourceOriginKernel(
	at int,
	family contracts.BuiltinResourceFamily,
	key, fact string,
	value flowvalue.Value,
) bool {
	witness := v.resourceOriginWitness(at, family, key, fact, value)
	return pklineage.VerifyResourceFactLineage(witness)
}

func (v runtimeFactLineageVerifier) resourceOriginWitness(at int, family contracts.BuiltinResourceFamily, key, fact string, value flowvalue.Value) pklineage.ResourceFactLineageWitness {
	return pklineage.ResourceFactLineageWitness{
		CFG:  v.ResourceCFG(at, v.SourceNodes()),
		Node: at, Fact: fact, Value: flowcertificate.KernelProofValue(value),
		Transitions: v.ResourceFactLineageTransitions(family, key, fact, value),
		Edges:       v.ResourceFactLineageEdges(family, key, at),
	}
}

func (v runtimeFactLineageVerifier) ResourceFactLineageTransitions(
	family contracts.BuiltinResourceFamily,
	resourceKey, fact string,
	value flowvalue.Value,
) []pklineage.ResourceFactTransition {
	result := make([]pklineage.ResourceFactTransition, 0, len(v.nodes))
	for index, node := range v.nodes {
		transition, ok := v.ResourceFactLineageTransition(index, node, family, fact, value)
		if !ok {
			// Missing transitions still reject any candidate path that needs them.
			continue
		}
		result = append(result, transition)
	}
	return result
}

func (v runtimeFactLineageVerifier) ResourceFactLineageTransition(
	index int,
	node flowcfg.Node,
	family contracts.BuiltinResourceFamily,
	fact string,
	value flowvalue.Value,
) (pklineage.ResourceFactTransition, bool) {
	if lineage, call := runtimeFactCallLineage(node, fact, value, v.effects, v.invocations, v.proof); call {
		return v.ResourceFactCallTransition(index, node, fact, value, lineage)
	}
	mutation, found := v.ResourceMutation(index, node)
	if !found || mutation.family == contracts.BuiltinResourceNone {
		return pklineage.ResourceFactTransition{Node: index, Preserve: true}, true
	}
	if mutation.family != family {
		return pklineage.ResourceFactTransition{Node: index, Preserve: true}, true
	}
	return resourceFactMutationTransition(v, index, node, family, fact, mutation, v.ResourceProfile())
}

func (v runtimeFactLineageVerifier) ResourceFactCallTransition(
	index int,
	node flowcfg.Node,
	fact string,
	value flowvalue.Value,
	lineage runtimeFactCallDisposition,
) (pklineage.ResourceFactTransition, bool) {
	switch lineage {
	case runtimeFactCallPreserves:
		witness, ok := v.RuntimeFactCallPreserveTransition(node, fact)
		return pklineage.ResourceFactTransition{Node: index, PreserveCall: &witness}, ok
	case runtimeFactCallProduces:
		witness, ok := v.RuntimeFactCallTransition(node, fact)
		return pklineage.ResourceFactTransition{Node: index, Call: &witness}, ok && witness.Value == flowcertificate.KernelProofValue(value)
	default:
		return pklineage.ResourceFactTransition{}, false
	}
}

func resourceFactMutationTransition(
	v runtimeFactLineageVerifier,
	index int,
	node flowcfg.Node,
	family contracts.BuiltinResourceFamily,
	fact string,
	mutation runtimeResourceMutation,
	profile pkvalue.EngineProfile,
) (pklineage.ResourceFactTransition, bool) {
	_, operation := floweval.ResourceOperation(resourceMutationCommand(node))
	value, valueOK := resourceMutationValue(node, operation)
	_, mutationKey, keyOK := runtimeResourceFact(mutation.key)
	if !mutation.literal || !valueOK || !keyOK {
		return pklineage.ResourceFactTransition{}, false
	}
	witness := pklineage.ResourceStateWitness{
		Source: node.Text(), Engine: profile, NamePolicy: v.ResourceNamePolicy(), SyntaxPolicy: v.ResourceSyntaxPolicy(), Authority: v.ResourceAuthority().FunctionAvailability(), Family: resourceKernelFamily(family), Key: mutationKey,
		Value: flowcertificate.KernelProofValue(value),
	}
	if mutation.key != fact {
		return pklineage.ResourceFactTransition{Node: index, PreserveResource: &witness}, true
	}
	return pklineage.ResourceFactTransition{Node: index, Witness: witness}, true
}

func resourceMutationCommand(node flowcfg.Node) string {
	if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok && assignment.Value.Parsed {
		if expression, ok := assignment.Value.Node(); ok && expression.Kind == model.ExprCall {
			return flowir.Key(assignment.Value.Arena.SymbolValue(expression.Symbol()))
		}
	}
	return node.Command()
}

func resourceMutationValue(node flowcfg.Node, operation contracts.BuiltinResourceOperation) (flowvalue.Value, bool) {
	switch operation {
	case contracts.BuiltinResourceCreate:
		return flowvalue.Constant(1), true
	case contracts.BuiltinResourceRelease:
		return flowvalue.Constant(0), true
	default:
		return flowvalue.Value{}, false
	}
}

func (v runtimeFactLineageVerifier) ResourceFactLineageEdges(
	family contracts.BuiltinResourceFamily,
	resourceKey string,
	candidate int,
) []pklineage.ResourceFactEdgeTransition {
	var result []pklineage.ResourceFactEdgeTransition
	for index, node := range v.nodes {
		state, _ := v.states.Reader(index)
		present, conditionFamily, conditionKey, ok := resourceExistenceConditionFact(node, state)
		if !ok || conditionFamily != family || conditionKey != resourceKey {
			continue
		}
		trueTarget, falseTarget, ok := resourceLineageBranchTargets(v.nodes, index)
		if !ok {
			return nil
		}
		for _, branch := range []struct {
			target int
			truth  bool
		}{{trueTarget, true}, {falseTarget, false}} {
			target, branchTrue := branch.target, branch.truth
			if target < 0 || target >= len(v.nodes) {
				return nil
			}
			if !resourceLineageBranchContains(v.nodes, index, target, candidate) {
				continue
			}
			result = append(result, pklineage.ResourceFactEdgeTransition{
				From: index, To: target, Source: node.Text(),
				Family: resourceKernelFamily(family), Key: resourceKey,
				Value: flowcertificate.KernelProofValue(flowvalue.Constant(boolInt(present == branchTrue))),
			})
		}
	}
	return result
}

func resourceExistenceEdgeFact(nodes []flowcfg.Node, at, next int, in flowstate.Reader) (string, flowvalue.Value, bool) {
	if at < 0 || at >= len(nodes) || next < 0 || next >= len(nodes) {
		return "", flowvalue.Value{}, false
	}
	present, family, resourceKey, ok := resourceExistenceConditionFact(nodes[at], in)
	if !ok {
		return "", flowvalue.Value{}, false
	}
	fact := resourceStateFactPrefix + floweval.ResourceFamilyName(family) + ":" + resourceKey
	if current, found := in.LookupFact(flowstate.NewFactKey(fact)); found && current.IsConstant() {
		return "", flowvalue.Value{}, false
	}
	yes, no, ok := resourceLineageBranchTargets(nodes, at)
	if !ok || yes == no || next != yes && next != no {
		return "", flowvalue.Value{}, false
	}
	value := boolInt(present == (next == yes))
	edge := pklineage.ResourceFactEdgeTransition{From: at, To: next, Source: nodes[at].Text(), Family: resourceKernelFamily(family), Key: resourceKey, Value: pkvalue.Constant(value)}
	witness := pklineage.ResourceFactLineageWitness{
		CFG:  graph.CFGCertificate{Nodes: runtimeFactLineageNodes(nodes), NamePolicy: flowcfg.CfgNodeIR(nodes[at]).NamePolicy(), SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(nodes[at]), Profile: flowcertificate.KernelProofProfile(in)},
		Node: next, Fact: fact, Value: edge.Value, Edges: []pklineage.ResourceFactEdgeTransition{edge},
	}
	if !pklineage.VerifyResourceFactLineage(witness) {
		return "", flowvalue.Value{}, false
	}
	return fact, flowvalue.Constant(value), true
}

func resourceLineageBranchContains(nodes []flowcfg.Node, from, target, candidate int) bool {
	if candidate == target {
		return true
	}
	if from < 0 || from >= len(nodes) || candidate < 0 || candidate >= len(nodes) ||
		nodes[from].Command() == "SIF" {
		return false
	}
	depth := 0
	for index := from + 1; index < len(nodes); index++ {
		switch nodes[index].Command() {
		case "IF":
			depth++
		case "ENDIF":
			if depth == 0 {
				return candidate >= target && candidate < index
			}
			depth--
		case "ELSEIF", "ELSE":
			if depth == 0 && target == from+1 {
				return candidate >= target && candidate < index
			}
		}
	}
	return false
}

func resourceExistenceConditionFact(node flowcfg.Node, readers ...flowstate.Reader) (bool, contracts.BuiltinResourceFamily, string, bool) {
	profile := pkvalue.EngineCommon
	if len(readers) > 0 {
		profile = flowcertificate.KernelProofProfile(readers[0])
	}
	return resourceExistenceConditionFactWithProfile(node, profile, readers...)
}

func resourceExistenceConditionFactWithProfile(node flowcfg.Node, profile pkvalue.EngineProfile, readers ...flowstate.Reader) (bool, contracts.BuiltinResourceFamily, string, bool) {
	command := node.Command()
	if command != "IF" && command != "ELSEIF" && command != "SIF" {
		return false, contracts.BuiltinResourceNone, "", false
	}
	expression := flowcfg.CfgNodeIR(node).CachedExpression()
	if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(expression.Expression) {
		return false, contracts.BuiltinResourceNone, "", false
	}
	root := expression.Arena.NodeAt(expression.Expression)
	present := true
	if root.Kind == model.ExprUnary && expression.Arena.SymbolValue(root.Symbol()) == "!" {
		present = false
		root = expression.Arena.NodeAt(root.Left)
	}
	if root.Kind != model.ExprCall || root.Count != 1 {
		return false, contracts.BuiltinResourceNone, "", false
	}
	rawName := expression.Arena.SymbolValue(root.Symbol())
	policy := flowcfg.CfgNodeIR(node).NamePolicy()
	if len(readers) > 0 && flowcertificate.AbstractBuiltinShadowed(readers[0], flowir.FunctionReferenceName(policy, rawName)) {
		return false, contracts.BuiltinResourceNone, "", false
	}
	if _, ok := flowir.BuiltinSpecForPolicy(policy, rawName); !ok {
		return false, contracts.BuiltinResourceNone, "", false
	}
	name, nameOK := policy.Normalize(pkpolicy.NameFunctions, rawName)
	if !nameOK {
		return false, contracts.BuiltinResourceNone, "", false
	}
	name = flowir.Key(name)
	spec, ok := proofcontracts.VerifierContracts[name]
	if !ok || spec.Transfer != "resource-exist" {
		return false, contracts.BuiltinResourceNone, "", false
	}
	family := resourceFamilyFromKernelName(spec.ResourceFamily)
	if family == contracts.BuiltinResourceNone || family == contracts.BuiltinResourceGraphics && profile != pkvalue.EngineEmueraEM {
		return false, contracts.BuiltinResourceNone, "", false
	}
	operand := flowir.OperandIR{Arena: expression.Arena, Expression: expression.Arena.ArgumentAt(int(root.Left)), Parsed: true}
	if !LiteralResourceOperand(family, operand) {
		return false, contracts.BuiltinResourceNone, "", false
	}
	value := floweval.EvalAbstractID(operand.Arena, operand.Expression, nil)
	fact, ok := floweval.ResourceStateKeyValueForProfile(family, value, profile)
	if !ok {
		return false, contracts.BuiltinResourceNone, "", false
	}
	_, factKey, ok := runtimeResourceFact(fact)
	return present, family, factKey, ok
}

func resourceFamilyFromKernelName(name string) contracts.BuiltinResourceFamily {
	switch name {
	case "map":
		return contracts.BuiltinResourceMap
	case "xml":
		return contracts.BuiltinResourceXML
	case "datatable":
		return contracts.BuiltinResourceDataTable
	case "graphics":
		return contracts.BuiltinResourceGraphics
	case "sprite":
		return contracts.BuiltinResourceSprite
	default:
		return contracts.BuiltinResourceNone
	}
}

func resourceLineageBranchTargets(nodes []flowcfg.Node, at int) (trueTarget, falseTarget int, ok bool) {
	if at < 0 || at >= len(nodes) {
		return 0, 0, false
	}
	command := nodes[at].Command()
	if command == "SIF" {
		if at+2 >= len(nodes) {
			return 0, 0, false
		}
		return at + 1, at + 2, true
	}
	if command != "IF" && command != "ELSEIF" {
		return 0, 0, false
	}
	boundary, end := scanResourceBranch(nodes, at)
	if end < 0 {
		return 0, 0, false
	}
	bodyEnd, after := end, end+1
	if boundary >= 0 {
		bodyEnd = boundary
		if nodes[boundary].Command() == "ELSE" {
			return resourceLineageBranchTarget(at, bodyEnd, after), boundary + 1, true
		}
		return resourceLineageBranchTarget(at, bodyEnd, after), boundary, true
	}
	return resourceLineageBranchTarget(at, bodyEnd, after), end, true
}

func scanResourceBranch(nodes []flowcfg.Node, at int) (boundary, end int) {
	depth, boundary, end := 0, -1, -1
	for index := at + 1; index < len(nodes); index++ {
		switch nodes[index].Command() {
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

func resourceLineageBranchTarget(branch, bodyEnd, after int) int {
	if branch+1 == bodyEnd {
		return after
	}
	return branch + 1
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (v runtimeFactLineageVerifier) VerifyResourceOriginNode(
	index int,
	node flowcfg.Node,
	family contracts.BuiltinResourceFamily,
	key, fact string,
	value flowvalue.Value,
) runtimeOriginDisposition {
	if lineage, call := runtimeFactCallLineage(node, fact, value, v.effects, v.invocations, v.proof); call {
		return resourceCallOriginDisposition(lineage)
	}
	mutation, found := v.ResourceMutation(index, node)
	if found && mutation.family == family {
		return v.ResourceMutationOriginDisposition(node, mutation, family, key, fact, value)
	}
	if found {
		return runtimeOriginContinues
	}
	if isJoin(node.Command()) {
		return runtimeOriginContinues
	}
	if _, _, _, ok := resourceExistenceConditionFact(node); ok {
		return runtimeOriginContinues
	}
	if v.ResourceSourcePreservesFamily(node, family) {
		return runtimeOriginContinues
	}
	if runtimeFactOriginBarrier(node) {
		return runtimeOriginRejected
	}
	return runtimeOriginContinues
}

func resourceCallOriginDisposition(lineage runtimeFactCallDisposition) runtimeOriginDisposition {
	switch lineage {
	case runtimeFactCallPreserves:
		return runtimeOriginContinues
	case runtimeFactCallProduces:
		return runtimeOriginAccepted
	default:
		return runtimeOriginRejected
	}
}

func (v runtimeFactLineageVerifier) ResourceMutationOriginDisposition(
	node flowcfg.Node,
	mutation runtimeResourceMutation,
	family contracts.BuiltinResourceFamily,
	key, fact string,
	value flowvalue.Value,
) runtimeOriginDisposition {
	if mutation.literal && mutation.key != fact {
		return runtimeOriginContinues
	}
	witness := pklineage.ResourceStateWitness{
		Source: node.Text(), Engine: v.ResourceProfile(), NamePolicy: v.ResourceNamePolicy(), SyntaxPolicy: v.ResourceSyntaxPolicy(), Authority: v.ResourceAuthority().FunctionAvailability(), Family: resourceKernelFamily(family), Key: key,
		Value: flowcertificate.KernelProofValue(value),
	}
	if mutation.literal && pklineage.VerifyResourceState(witness) {
		return runtimeOriginAccepted
	}
	return runtimeOriginRejected
}

func (v runtimeFactLineageVerifier) ResourceProfile() pkvalue.EngineProfile {
	if v.proof != nil {
		return v.proof.Profile
	}
	return pkvalue.EngineCommon
}

func (v runtimeFactLineageVerifier) ResourceNamePolicy() pkpolicy.NamePolicy {
	if v.proof != nil {
		return v.proof.NamePolicy
	}
	return pkpolicy.NamePolicy{}
}

func (v runtimeFactLineageVerifier) ResourceSyntaxPolicy() pkpolicy.SyntaxPolicy {
	if v.proof != nil {
		return v.proof.SyntaxPolicy
	}
	return pkpolicy.SyntaxPolicy{}
}

func (v runtimeFactLineageVerifier) ResourceAuthority() *graph.CFGAuthority {
	if v.proof != nil {
		return v.proof.CfgAuthority
	}
	return nil
}

func (v runtimeFactLineageVerifier) ResourceCFG(node int, nodes []graph.Node) graph.CFGCertificate {
	cfg := graph.CFGCertificate{
		Nodes: nodes, NamePolicy: v.ResourceNamePolicy(), SyntaxPolicy: v.ResourceSyntaxPolicy(),
		Profile: v.ResourceProfile(), Authority: v.ResourceAuthority(),
	}
	if node >= 0 && node < len(v.nodes) {
		cfg.FunctionIdentity = flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[node]))
	}
	return cfg
}

func (v runtimeFactLineageVerifier) ResourceSourcePreservesFamily(node flowcfg.Node, family contracts.BuiltinResourceFamily) bool {
	return pklineage.ResourceSourcePreservesFamily(
		node.Text(), resourceKernelFamily(family), v.ResourceNamePolicy(), v.ResourceSyntaxPolicy(), v.ResourceAuthority(),
		v.ResourceProfile(),
	)
}

func (v runtimeFactLineageVerifier) ResourceMutation(index int, node flowcfg.Node) (runtimeResourceMutation, bool) {
	ir := flowcfg.CfgNodeIR(node)
	if family, operation := floweval.ResourceOperation(node.Command()); flowcertificate.ResourceMutationOperation(operation) {
		operand, ok := ir.CachedOperands().At(0)
		if !ok {
			return runtimeResourceMutation{family: family}, family != contracts.BuiltinResourceNone
		}
		return v.ResourceMutationOperand(index, family, operand, v.proof.Source(ir))
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Value.Parsed {
		return runtimeResourceMutation{}, false
	}
	expression, ok := assignment.Value.Node()
	if !ok || expression.Kind != model.ExprCall || expression.Count == 0 {
		return runtimeResourceMutation{}, false
	}
	command := flowir.Key(assignment.Value.Arena.SymbolValue(expression.Symbol()))
	family, operation := floweval.ResourceOperation(command)
	if !flowcertificate.ResourceMutationOperation(operation) {
		return runtimeResourceMutation{}, false
	}
	operand := flowir.OperandIR{
		Arena: assignment.Value.Arena, Expression: assignment.Value.Arena.ArgumentAt(int(expression.Left)), Parsed: true,
	}
	return v.ResourceMutationOperand(index, family, operand, assignment.Value.Source())
}

func (v runtimeFactLineageVerifier) ResourceMutationOperand(
	index int,
	family contracts.BuiltinResourceFamily,
	operand flowir.OperandIR,
	source string,
) (runtimeResourceMutation, bool) {
	mutation := runtimeResourceMutation{family: family, source: source}
	state, reached := v.states.Reader(index)
	if !reached || !LiteralResourceOperand(family, operand) {
		return mutation, true
	}
	value := floweval.EvalAbstractStateID(operand.Arena, operand.Expression, floweval.Context{Reader: state})
	mutation.key, mutation.literal = floweval.ResourceStateKeyValueForProfile(family, value, flowcertificate.KernelProofProfile(state))
	return mutation, true
}

func LiteralResourceOperand(family contracts.BuiltinResourceFamily, operand flowir.OperandIR) bool {
	node, ok := operand.Node()
	if !ok {
		return false
	}
	switch family {
	case contracts.BuiltinResourceMap, contracts.BuiltinResourceDataTable, contracts.BuiltinResourceSprite:
		return node.Kind == model.ExprString
	case contracts.BuiltinResourceXML:
		return node.Kind == model.ExprString || node.Kind == model.ExprInteger
	case contracts.BuiltinResourceGraphics:
		return node.Kind == model.ExprInteger
	default:
		return false
	}
}

func runtimeResourceFact(fact string) (contracts.BuiltinResourceFamily, string, bool) {
	if !strings.HasPrefix(fact, resourceStateFactPrefix) {
		return contracts.BuiltinResourceNone, "", false
	}
	rest := strings.TrimPrefix(fact, resourceStateFactPrefix)
	familyName, key, found := strings.Cut(rest, ":")
	if !found {
		return contracts.BuiltinResourceNone, "", false
	}
	for _, family := range []contracts.BuiltinResourceFamily{
		contracts.BuiltinResourceMap, contracts.BuiltinResourceXML, contracts.BuiltinResourceDataTable, contracts.BuiltinResourceGraphics, contracts.BuiltinResourceSprite,
	} {
		if floweval.ResourceFamilyName(family) == familyName {
			return family, key, true
		}
	}
	return contracts.BuiltinResourceNone, "", false
}

func resourceKernelFamily(family contracts.BuiltinResourceFamily) string {
	switch family {
	case contracts.BuiltinResourceMap:
		return "map"
	case contracts.BuiltinResourceXML:
		return "xml"
	case contracts.BuiltinResourceDataTable:
		return "datatable"
	case contracts.BuiltinResourceGraphics:
		return "graphics"
	case contracts.BuiltinResourceSprite:
		return "sprite"
	default:
		return ""
	}
}
