package check

import "github.com/prepaser/eracheck/internal/model"

func ConstructionSelector(declaration model.ValueDeclaration, args []model.ExprID, noTarget model.TriState) int {
	rank := len(declaration.Dimensions)
	if declaration.Character {
		rank++
	}
	hasIndex := false
	for i, arg := range args {
		if arg == 0 {
			continue
		}
		hasIndex = true
		if i >= rank {
			return ConstructionRank
		}
	}
	if hasIndex && declaration.Character && rank == 2 && (len(args) < 2 || args[1] == 0) {
		switch noTarget {
		case model.TriEnabled:
			return ConstructionRank
		case model.TriUnknown:
			return ConstructionUncertain
		}
	}
	if hasIndex && (rank > 2 || rank == 2 && !declaration.Character) {
		for i := 0; i < rank; i++ {
			if i >= len(args) || args[i] == 0 {
				return ConstructionRank
			}
		}
	}
	return ConstructionValid
}
