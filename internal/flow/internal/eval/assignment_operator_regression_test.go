package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestConstantAssignmentShifts(t *testing.T) {
	values := map[string]int{"USER_X": 5}
	for _, step := range []struct {
		source string
		want   int
	}{
		{"USER_X <<= 2", 20},
		{"USER_X >>= 1", 10},
	} {
		name, value, ok := ConstantAssignment(flowir.ParseStatement(step.source), values)
		if !ok || name != "USER_X" || value != step.want {
			t.Fatalf("%q = %q, %d, %t", step.source, name, value, ok)
		}
		values[name] = value
	}
}
