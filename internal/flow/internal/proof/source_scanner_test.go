package proof

import (
	"strings"
	"testing"
)

func TestEscapedIndexExpression(t *testing.T) {
	source := `"x\"+y" + OUT`
	expr, end, ok := abstractIndexExpression(source, 0)
	if !ok || expr != `"x\"+y"` || end != strings.Index(source, " + OUT") {
		t.Fatalf("abstractIndexExpression=%q, %d, %v", expr, end, ok)
	}
}
