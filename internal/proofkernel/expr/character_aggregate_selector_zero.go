package expr

func characterAggregateSelectorZeroAfterIncrement(c ExprCertificate) bool {
	if c.Source == "" || c.Facts == nil || c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	call := c.Nodes[c.Root]
	if call.Kind != ExprCall || call.Provenance != BuiltinProvenance ||
		call.Symbol != "SUMCARRAY" && call.Symbol != "MAXCARRAY" && call.Symbol != "MINCARRAY" ||
		!validZeroDivisionCallNodeAt(c, c.Root, call) {
		return false
	}
	args, ok := nodeArgs(c, call)
	if !ok || len(args) != 3 || args[0] == 0 || args[1] == 0 || args[2] == 0 ||
		int(args[0]) >= len(c.Nodes) || int(args[1]) >= len(c.Nodes) || int(args[2]) >= len(c.Nodes) {
		return false
	}
	reference := c.Nodes[args[0]]
	if reference.Kind != ExprArray || !characterAggregateReference(c, call.Symbol, reference) {
		return false
	}
	update := c.Nodes[args[1]]
	target, valid := scalarMutationTarget(c, update)
	if !valid || !authenticatedScalarMutation(c, target, false) {
		return false
	}
	before, valid := replayFact(c, target)
	if !valid || !before.Constant() {
		return false
	}
	if _, valid = scalarMutationPost(update.Symbol, before); !valid {
		return false
	}
	if characterAggregateSelectorReads(c, args[2], target.Symbol, make(map[uint32]bool)) ||
		!certificatePrefixCompletesAt(c, args[2], make([]bool, len(c.Nodes))) ||
		ExpressionContainsStatefulCall(c, args[2]) {
		return false
	}
	if _, valid = verifyRoot(c, args[2]); !valid {
		return false
	}
	selectors, valid := nodeArgs(c, reference)
	if !valid {
		return false
	}
	for _, selector := range selectors {
		if selector == 0 || int(selector) >= len(c.Nodes) || ExpressionContainsStatefulCall(c, selector) {
			return false
		}
		if characterAggregateSelectorReads(c, selector, target.Symbol, make(map[uint32]bool)) {
			return false
		}
		result := validateZeroDivisionNode(c, selector, make([]bool, len(c.Nodes)))
		if result.valid && result.fault {
			return true
		}
		if !certificatePrefixCompletesAt(c, selector, make([]bool, len(c.Nodes))) {
			return false
		}
	}
	return false
}

func characterAggregateSelectorReads(c ExprCertificate, id uint32, name string, visited map[uint32]bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visited[id] {
		return false
	}
	visited[id] = true
	node := c.Nodes[id]
	if node.Kind == ExprFact && c.NamePolicy.Equal(NameVariables, node.Symbol, name) {
		return true
	}
	switch node.Kind {
	case ExprUnary:
		return characterAggregateSelectorReads(c, node.Left, name, visited)
	case ExprBinary:
		return characterAggregateSelectorReads(c, node.Left, name, visited) || characterAggregateSelectorReads(c, node.Right, name, visited)
	case ExprConditional:
		return characterAggregateSelectorReads(c, node.Left, name, visited) || characterAggregateSelectorReads(c, node.Right, name, visited) || characterAggregateSelectorReads(c, node.Third, name, visited)
	case ExprArray, ExprCall:
		args, ok := nodeArgs(c, node)
		if !ok {
			return true
		}
		for _, arg := range args {
			if characterAggregateSelectorReads(c, arg, name, visited) {
				return true
			}
		}
	}
	return false
}
