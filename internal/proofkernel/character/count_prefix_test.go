package character

import (
	"math"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestCharacterCountCopyPrefixAuthenticatesSequentialOperands(t *testing.T) {
	for _, test := range []struct {
		name, source, argumentSource string
		previous                     value.Value
		argument                     int
		count                        int
		ok                           bool
	}{
		{"first", "ADDCOPYCHARA 0,1", "0", value.Constant(1), 0, 1, true},
		{"second", "ADDCOPYCHARA 0,1", "1", value.Constant(1), 1, 2, true},
		{"later-invalid-index", "ADDCOPYCHARA 0,1,3", "3", value.Constant(1), 2, 3, true},
		{"failed-prior-copy", "ADDCOPYCHARA 0,2,0", "0", value.Constant(1), 2, 0, false},
		{"negative-position", "ADDCOPYCHARA 0,1", "0", value.Constant(1), -1, 0, false},
		{"missing-position", "ADDCOPYCHARA 0,1", "1", value.Constant(1), 2, 0, false},
		{"source-mismatch", "ADDCOPYCHARA 0,1", "0", value.Constant(1), 1, 0, false},
		{"side-effect", "ADDCOPYCHARA 0,USER_N++", "USER_N++", value.Constant(1), 1, 0, false},
		{"nonliteral-later", "ADDCOPYCHARA 0,1,GETNUM(ITEMPRICE,\"x\",1)", "1", value.Constant(1), 1, 0, false},
		{"faulting-later", "ADDCOPYCHARA 0,1,1/0", "1", value.Constant(1), 1, 0, false},
		{"unknown-count", "ADDCOPYCHARA 0,1", "1", value.Unknown(), 1, 0, false},
		{"negative-count", "ADDCOPYCHARA 0,1", "0", value.Constant(-1), 0, 0, false},
		{"maximum-count", "ADDCOPYCHARA 0,0", "0", value.Constant(math.MaxInt32), 1, 0, false},
		{"last-representable-count", "ADDCOPYCHARA 0,0", "0", value.Constant(math.MaxInt32 - 1), 1, math.MaxInt32, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			count, ok := VerifyCharacterCountCopyPrefix(test.source, test.previous, test.argument, test.argumentSource)
			if ok != test.ok || ok && count != value.Constant(test.count) || !ok && count != value.Unknown() {
				t.Fatalf("prefix = %v/%v, want %d/%v", count, ok, test.count, test.ok)
			}
		})
	}
}
