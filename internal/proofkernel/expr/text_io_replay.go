package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func replayTextIOZero(c ExprCertificate) bool {
	if c.Source == "" || c.Profile != EngineEmueraEM || c.Facts == nil || c.ArrayDeclarations == nil || c.EvaluationSources == nil || c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	call := c.Nodes[c.Root]
	if call.Kind != ExprCall || call.Provenance != BuiltinProvenance || call.Symbol != "SAVETEXT" && call.Symbol != "LOADTEXT" || !validZeroDivisionCallNodeAt(c, c.Root, call) {
		return false
	}
	args, ok := nodeArgs(c, call)
	file := 0
	if call.Symbol == "SAVETEXT" {
		file = 1
	}
	if !ok || len(args) <= file+1 {
		return false
	}
	updateIndex := -1
	for i, id := range args {
		if i == file {
			continue
		}
		if id == 0 || int(id) >= len(c.Nodes) {
			return false
		}
		node := c.Nodes[id]
		if node.Kind == ExprUnary && (node.Symbol == "++" || node.Symbol == "--" || node.Symbol == "++post" || node.Symbol == "--post") {
			if i <= file || updateIndex >= 0 {
				return false
			}
			updateIndex = i
			continue
		}
		if !literalZeroExpression(c, id, make([]bool, len(c.Nodes))) || !certificatePrefixCompletes(c, id) {
			return false
		}
	}
	if updateIndex < 0 {
		return false
	}
	update := c.Nodes[args[updateIndex]]
	target, ok := scalarMutationTarget(c, update)
	if !ok || !authenticatedScalarMutation(c, target, true) {
		return false
	}
	facts := &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
	c.Facts = facts
	initial, ok := replayFact(c, target)
	if !ok || !initial.Constant() {
		return false
	}
	post, ok := scalarMutationPost(update.Symbol, initial)
	if !ok || !post.Constant() || !preflightZeroDivisionNode(c, args[file], make([]bool, len(c.Nodes))) {
		return false
	}
	var replay func(uint32, int) (Value, bool, bool)
	replay = func(id uint32, depth int) (Value, bool, bool) {
		if id == 0 || int(id) >= len(c.Nodes) || depth > 64 {
			return Unknown(), false, false
		}
		n := c.Nodes[id]
		switch n.Kind {
		case ExprInteger:
			return n.Value, n.Provenance == LiteralProvenance, false
		case ExprFact:
			v, valid := replayFact(c, n)
			if !valid || !v.Constant() || n.Symbol != target.Symbol {
				return Unknown(), false, false
			}
			return post, true, false
		case ExprUnary:
			if n.Symbol != "+" && n.Symbol != "-" {
				return Unknown(), false, false
			}
			v, valid, fault := replay(n.Left, depth+1)
			if !valid || fault {
				return v, valid, fault
			}
			v, valid = replayUnaryValue(n.Symbol, v, true)
			return v, valid, false
		case ExprBinary:
			if n.Symbol != "+" && n.Symbol != "-" && n.Symbol != "*" && n.Symbol != "/" && n.Symbol != "%" {
				return Unknown(), false, false
			}
			first, second := n.Left, n.Right
			if contracts.BinaryFor(n.Symbol).DivisorFirst {
				first, second = second, first
			}
			a, valid, fault := replay(first, depth+1)
			if !valid || fault {
				return a, valid, fault
			}
			if (n.Symbol == "/" || n.Symbol == "%") && a == Constant(0) {
				return Unknown(), true, true
			}
			b, valid, fault := replay(second, depth+1)
			if !valid || fault {
				return b, valid, fault
			}
			if first != n.Left {
				a, b = b, a
			}
			v, valid := replayBinaryValues(n.Symbol, a, true, b, true)
			return v, valid, false
		}
		return Unknown(), false, false
	}
	_, valid, fault := replay(args[file], 0)
	return valid && fault && facts.unchanged()
}

func textIOHasEarlyMutation(c ExprCertificate) bool {
	if c.Profile != EngineEmueraEM || c.Root == 0 || int(c.Root) >= len(c.Nodes) {
		return false
	}
	node := c.Nodes[c.Root]
	if node.Kind != ExprCall || node.Provenance != BuiltinProvenance || node.Symbol != "SAVETEXT" && node.Symbol != "LOADTEXT" {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	file := 0
	if node.Symbol == "SAVETEXT" {
		file = 1
	}
	for _, arg := range args[min(file+1, len(args)):] {
		if expressionContainsStatefulCall(c, arg, map[uint32]bool{}) {
			return true
		}
	}
	return false
}

func textIOPrefixZero(c ExprCertificate) bool {
	node := c.Nodes[c.Root]
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	for _, index := range BuiltinArgumentOrderForProfile(node.Symbol, len(args), c.Profile) {
		id := args[index]
		if _, unsafe := scanExpressionEvaluation(c, id, false, map[uint32]bool{}); unsafe {
			return false
		}
		result := validateZeroDivisionNode(c, id, make([]bool, len(c.Nodes)))
		if !result.valid {
			return false
		}
		if result.fault {
			return true
		}
		if expressionContainsStatefulCall(c, id, map[uint32]bool{}) {
			return false
		}
		if !certificatePrefixCompletes(c, id) {
			return false
		}
	}
	return false
}
