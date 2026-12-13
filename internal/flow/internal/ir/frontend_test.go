package ir

import (
	"testing"
)

func TestCommandIRRetainsTrailingEmptyArgument(t *testing.T) {
	ir := newCommandIR(Location{}, ParseStatement(`SAVEDATA 1, "text",`))
	if got := ir.ArgumentSources(); len(got) != 3 || got[0] != "1" || got[1] != ` "text"` || got[2] != "" {
		t.Fatalf("arguments = %#v", got)
	}
}
