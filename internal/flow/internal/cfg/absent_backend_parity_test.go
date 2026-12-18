package cfg

import (
	"github.com/prepaser/eracheck/internal/proofpolicy"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestAbsentOptionalCallStateParity(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nTRYCALL USER_MISSING\nRETURN\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	files := result.Project.SourceView()
	file := files[0]
	names := proofpolicy.Names(result.Runtime)
	syntax := proofpolicy.Syntax(result.Runtime, false)
	catalog := proofsource.CompileDeclarationSnapshot(flowcertificate.ProjectSourceReader{Sources: files, Runtime: result.Runtime}, names)
	context := graph.NewContext(catalog)
	defer context.Release()
	proof := &flowcertificate.SourceAuthorities{CfgAuthority: graph.NewCFGAuthority(context, syntax, pkvalue.EngineEmueraEM), NamePolicy: names, SyntaxPolicy: syntax, Profile: pkvalue.EngineEmueraEM, Runtime: result.Runtime}
	var lines []model.FlowLine
	for _, line := range file.Lines {
		if line.Analyze && file.StatementAt(line.Statement).Kind != model.StatementFunction {
			lines = append(lines, model.NewFlowLine(line.Statement, line.CFGCommand))
		}
	}
	source := &flowir.Source{Path: file.Path, Model: flowir.NewModelStatementView(file.IR, files, names), Flow: model.NewFlowFile(file, lines), SyntaxPolicy: syntax}
	nodes := make([]Node, len(lines))
	for i := range nodes {
		nodes[i] = Node{Source: source, SourceIndex: uint32(i), Scratch: &Frame{}, ConditionTrue: -1}
		nodes[i].Expression = CfgNodeIR(nodes[i]).CachedExpression()
		nodes[i].Evaluated = nodes[i].Scratch.EvaluatedOperands(CfgNodeIR(nodes[i]), false)
	}
	nodes[0].OptionalTargetAbsent = true
	if !AbsentOptionalCallPreserves(nodes[0], proof) {
		t.Fatal("optional call was not authenticated as absent")
	}
	compiled := compileFunction(nodes, nil, false)
	edges := compiled.Edges
	initial := flowvalue.Env{"USER_Z": flowvalue.Constant(0), "USER_X": flowvalue.Constant(5)}
	options := AbstractCFGPropagationOptions{RuntimeProof: proof, Hooks: incomingStateHook{}, NamePolicy: names}
	for name, run := range map[string]func() []flowvalue.Env{
		"map": func() []flowvalue.Env {
			return propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, options)
		},
		"materialized": func() []flowvalue.Env {
			return propagateAbstractCFGFactWithOptions(nodes, edges, initial, nil, nil, options)
		},
		"native": func() []flowvalue.Env {
			return propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
		},
		"small": func() []flowvalue.Env {
			return propagateAbstractCFGSmallTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
		},
		"overlay": func() []flowvalue.Env {
			return propagateAbstractCFGOverlayTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
		},
	} {
		t.Run(name, func(t *testing.T) {
			states := run()
			if value, ok := states[1]["USER_Z"]; !ok || !value.IsConstant() || value.Min != 0 {
				t.Errorf("lost unrelated fact: %#v", states[1])
			}
			if value, ok := states[1]["USER_Y"]; !ok || !value.IsConstant() || value.Min != 5 {
				t.Errorf("preservation hook missed incoming fact: %#v", states[1])
			}
		})
	}
}
