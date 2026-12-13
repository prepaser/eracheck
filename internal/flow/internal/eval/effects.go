package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func ConstantArraySuffixID(arena *flowir.Arena, array model.ExprNode) (string, bool) {
	var suffix strings.Builder
	for i := range int(array.Count) {
		value := EvalAbstractID(arena, arena.ArgumentAt(int(array.Left)+i), nil)
		if !value.IsConstant() {
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value.Min))
	}
	return suffix.String(), true
}

func MutatesCharacterState(command string) bool {
	switch command {
	case "DELALLCHARA", "ADDVOIDCHARA", "ADDDEFCHARA", "ADDCOPYCHARA",
		"ADDCHARA", "ADDSPCHARA", "DELCHARA", "COPYCHARA", "SWAPCHARA", "PICKUPCHARA":
		return true
	}
	return false
}
