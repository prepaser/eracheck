package expr

func mapSetHasStatefulKey(c ExprCertificate) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	call := c.Nodes[c.Root]
	if call.Kind != ExprCall || call.Symbol != "MAP_SET" || call.Provenance != BuiltinProvenance {
		return false
	}
	args, ok := nodeArgs(c, call)
	return ok && len(args) == 3 && expressionContainsStatefulCall(c, args[1], map[uint32]bool{})
}

func mapSetZeroAfterKey(c ExprCertificate) bool {
	if c.Source == "" || c.Profile != EngineEmueraEM || c.Facts == nil || c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	call := c.Nodes[c.Root]
	if call.Kind != ExprCall || call.Provenance != BuiltinProvenance || call.Symbol != "MAP_SET" || !validZeroDivisionCallNodeAt(c, c.Root, call) {
		return false
	}
	facts := &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
	c.Facts = facts
	args, ok := nodeArgs(c, call)
	if !ok || len(args) != 3 {
		return false
	}
	known, present := resourceCallState(c, call, args)
	if !known || !present || !certificatePrefixCompletes(c, args[0]) {
		return false
	}
	keyID, key, ok := mapSetTextArgument(c, args[1])
	if !ok {
		return false
	}
	_, value, ok := mapSetTextArgument(c, args[2])
	if !ok || value.Kind != ExprBinary || value.Symbol != "/" && value.Symbol != "%" ||
		value.Left == 0 || value.Right == 0 || int(value.Left) >= len(c.Nodes) || int(value.Right) >= len(c.Nodes) {
		return false
	}
	numerator, divisor := c.Nodes[value.Left], c.Nodes[value.Right]
	if numerator.Kind != ExprInteger || numerator.Provenance != LiteralProvenance || !numerator.Value.Constant() ||
		divisor.Kind != ExprFact || divisor.Provenance != MutableFactProvenance || !divisor.Present {
		return false
	}
	initial, ok := replayFact(c, divisor)
	if !ok || !initial.Constant() {
		return false
	}
	if key.Kind == ExprCall && key.Symbol == "MAP_RELEASE" {
		keyArgs, valid := nodeArgs(c, key)
		return valid && len(keyArgs) == 1 && keyArgs[0] != 0 && int(keyArgs[0]) < len(c.Nodes) &&
			c.Nodes[keyArgs[0]].Kind == ExprString && c.Nodes[keyArgs[0]].Provenance == LiteralProvenance &&
			c.Nodes[args[0]].Kind == ExprString && c.Nodes[args[0]].Provenance == LiteralProvenance &&
			c.Nodes[keyArgs[0]].Value.Text == c.Nodes[args[0]].Value.Text &&
			validZeroDivisionCallNodeAt(c, keyID, key) && initial.Min == 0 && facts.unchanged()
	}
	target, ok := scalarMutationTarget(c, key)
	if !ok || !c.NamePolicy.Equal(NameVariables, target.Symbol, divisor.Symbol) || c.ArrayDeclarations == nil || c.EvaluationSources == nil {
		return false
	}
	before, ok := replayFact(c, target)
	if !ok || before != initial {
		return false
	}
	if !authenticatedScalarMutation(c, target, false) {
		return false
	}
	after, valid := scalarMutationPost(key.Symbol, initial)
	return valid && after.Constant() && after.Min == 0 && facts.unchanged()
}

func mapSetTextArgument(c ExprCertificate, id uint32) (uint32, ExprNode, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return 0, ExprNode{}, false
	}
	call := c.Nodes[id]
	if call.Kind != ExprCall || call.Symbol != "TOSTR" || call.Provenance != BuiltinProvenance || !validZeroDivisionCallNodeAt(c, id, call) {
		return 0, ExprNode{}, false
	}
	args, ok := nodeArgs(c, call)
	if !ok || len(args) != 1 || args[0] == 0 || int(args[0]) >= len(c.Nodes) {
		return 0, ExprNode{}, false
	}
	return args[0], c.Nodes[args[0]], true
}
