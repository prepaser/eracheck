package cfg

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestRawStringTransferAcrossStateBackends(t *testing.T) {
	for _, test := range []struct {
		name, assignment string
		alias            bool
		wantX            int
	}{
		{"literal", "USER_S = TOSTR(++USER_X)", true, 0},
		{"formatted_increment", "USER_S = {++USER_X}", false, 1},
		{"target_increment", "USER_S:++USER_X = text", false, -1},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes, edges, _ := stateBackendCompile([]string{test.assignment, "PRINTV USER_X"})
			nodes[0].RawStringAssignment = true
			nodes[0].StringMayAlias = test.alias
			nodes[0].Evaluated = nodes[0].Scratch.RawStringAssignmentOperands(CfgNodeIR(nodes[0]), false)
			initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), "USER_N": flowvalue.Constant(5), "RESULTS": flowvalue.StringConstant("before"), "$ARRAY:RESULTS:0": flowvalue.StringConstant("before")}
			for name, run := range map[string]func() []flowvalue.Env{
				"map":     func() []flowvalue.Env { return stateBackendMap(nodes, edges, initial, nil, "") },
				"fact":    func() []flowvalue.Env { return stateBackendFact(nodes, edges, initial, nil, "") },
				"native":  func() []flowvalue.Env { return stateBackendFactNative(nodes, edges, initial, nil, "") },
				"small":   func() []flowvalue.Env { return stateBackendSmall(nodes, edges, initial, nil, "") },
				"overlay": func() []flowvalue.Env { return stateBackendOverlay(nodes, edges, initial, nil, "") },
			} {
				t.Run(name, func(t *testing.T) {
					states := run()
					if len(states) < 2 || states[1] == nil {
						t.Fatalf("missing successor state: %#v", states)
					}
					value, ok := states[1]["USER_X"]
					if test.wantX >= 0 && (!ok || !value.IsConstant() || value.Min != test.wantX) || test.wantX < 0 && ok {
						t.Fatalf("USER_X after assignment = %#v, present=%v", value, ok)
					}
					if test.alias {
						if _, ok := states[1]["RESULTS"]; ok {
							t.Fatal("aliased scalar string fact survived")
						}
						if _, ok := states[1]["$ARRAY:RESULTS:0"]; ok {
							t.Fatal("aliased array string fact survived")
						}
						if value, ok := states[1]["USER_N"]; !ok || !value.IsConstant() || value.Min != 5 {
							t.Fatalf("unrelated numeric fact was lost: %#v", states[1])
						}
					}
				})
			}
		})
	}
}

func TestExecutionOperandAcceptsOnlyAuthenticatedXMLOmissionShape(t *testing.T) {
	for _, test := range []struct {
		engine, source string
		parsed         bool
	}{
		{"emuera-em", `XML_GET("<r/>","/r",,1/0)`, true},
		{"emuera-em", `1+XML_GET("<r/>","/r",,1/0)`, true},
		{"emuera-em", `XML_GET("<r/>",,"/r",1)`, false},
		{"emuera-em", `USER_CALL(1,,2)`, false},
		{"emuera-em", `USER_CALL(XML_GET("<r/>","/r",,1),)`, false},
		{"emuera-1824", `XML_GET("<r/>","/r",,1/0)`, false},
		{"common", `XML_GET("<r/>","/r",,1/0)`, false},
	} {
		t.Run(test.engine+"/"+test.source, func(t *testing.T) {
			frame := &Frame{Engine: test.engine, SyntaxPolicy: model.DefaultSyntaxPolicy()}
			operand := frame.ParsedOperand(flowir.NewOperandIRIn(nil, test.source))
			if operand.Parsed != test.parsed || operand.Source() != test.source {
				t.Fatalf("operand = %#v, source %q, want parsed %v", operand, operand.Source(), test.parsed)
			}
		})
	}
}
