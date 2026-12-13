package model

import "testing"

func TestFlowLinePackedFields(t *testing.T) {
	line := NewFlowLine(StatementID(42), CFGPPElseIf)
	if line.Statement() != 42 || line.CFGCommand() != CFGPPElseIf || line.Empty() {
		t.Fatalf("flow line = %#v", line)
	}
	empty := line.WithEmpty()
	if !empty.Empty() || empty.Statement() != 42 || empty.CFGCommand() != CFGPPElseIf {
		t.Fatalf("empty flow line = %#v", empty)
	}
}

func TestFlowLineRejectsPackedOverflow(t *testing.T) {
	for _, test := range []struct {
		name      string
		statement StatementID
		command   CFGCommand
	}{
		{"statement", StatementID(1 << flowLineStatementBits), CFGNone},
		{"command", 1, CFGCommand(8)},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("NewFlowLine did not reject overflow")
				}
			}()
			NewFlowLine(test.statement, test.command)
		})
	}
}

func TestEmptyFlowFileBounds(t *testing.T) {
	file := NewFlowFile(SourceFile{}, nil)
	for _, index := range []int{-1, 0} {
		if _, ok := file.Line(index); ok {
			t.Fatalf("Line(%d) succeeded", index)
		}
		if _, ok := file.Function(index); ok {
			t.Fatalf("Function(%d) succeeded", index)
		}
	}
}
