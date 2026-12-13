package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"github.com/prepaser/eracheck/internal/model"
)

func VisitStringIdentifiers(arena *flowir.Arena, id model.ExprID, visit func(string)) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		visit(arena.SymbolValue(node.Symbol()))
	case model.ExprUnary:
		VisitStringIdentifiers(arena, node.Left, visit)
	case model.ExprBinary:
		VisitStringIdentifiers(arena, node.Left, visit)
		VisitStringIdentifiers(arena, node.Right, visit)
	case model.ExprConditional:
		VisitStringIdentifiers(arena, node.Left, visit)
		VisitStringIdentifiers(arena, node.Right, visit)
		VisitStringIdentifiers(arena, node.Third, visit)
	case model.ExprArray, model.ExprCall:
		for i := range int(node.Count) {
			VisitStringIdentifiers(arena, arena.ArgumentAt(int(node.Left)+i), visit)
		}
	}
}
