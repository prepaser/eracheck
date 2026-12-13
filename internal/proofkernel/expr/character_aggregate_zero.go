package expr

func characterAggregateZeroAfterIncrement(c ExprCertificate) bool {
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
		int(args[0]) >= len(c.Nodes) || int(args[1]) >= len(c.Nodes) || int(args[2]) >= len(c.Nodes) ||
		!characterAggregateReference(c, call.Symbol, c.Nodes[args[0]]) {
		return false
	}
	update := c.Nodes[args[1]]
	target, ok := scalarMutationTarget(c, update)
	if !ok || !authenticatedScalarMutation(c, target, false) {
		return false
	}
	before, ok := replayFact(c, target)
	if !ok || !before.Constant() {
		return false
	}
	after, ok := scalarMutationPost(update.Symbol, before)
	if !ok || !after.Constant() {
		return false
	}
	division := c.Nodes[args[2]]
	if division.Kind != ExprBinary || division.Symbol != "/" && division.Symbol != "%" || division.Left == 0 || division.Right == 0 ||
		int(division.Left) >= len(c.Nodes) || int(division.Right) >= len(c.Nodes) {
		return false
	}
	numerator, divisor := c.Nodes[division.Left], c.Nodes[division.Right]
	if numerator.Kind != ExprInteger || numerator.Provenance != LiteralProvenance || !numerator.Value.Constant() ||
		divisor.Kind != ExprFact || divisor.Provenance != MutableFactProvenance || !divisor.Present {
		return false
	}
	value, ok := replayFact(c, divisor)
	if !ok || !value.Constant() {
		return false
	}
	targetName, targetOK := c.NamePolicy.Normalize(NameVariables, target.Symbol)
	divisorName, divisorOK := c.NamePolicy.Normalize(NameVariables, divisor.Symbol)
	if !targetOK || !divisorOK {
		return false
	}
	if targetName == divisorName {
		if value != before {
			return false
		}
		value = after
	}
	return value.Min == 0
}
