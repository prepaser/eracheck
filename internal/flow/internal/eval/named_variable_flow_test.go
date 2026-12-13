package eval

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	model "github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func namedVariableTestPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
}

func TestNamedVariableReadTargetParsesLiteralName(t *testing.T) {
	actual, target, ok := NamedVariableReadTarget(`"VALUE"`, namedVariableTestPolicy(), pkpolicy.SyntaxPolicy{})
	if !ok || target != "VALUE" || actual.Kind != model.ActualName || actual.Name != "VALUE" {
		t.Fatalf("literal named target = %#v, %q, %v", actual, target, ok)
	}
}

func TestNamedSetterTransferPreservesUnrelatedFacts(t *testing.T) {
	source := `SETVAR "VALUE", 0`
	builder := model.NewIRBuilder([]string{source})
	target := builder.AddOperand(builder.SourceText(1, 7, 7))
	value := builder.AddOperand(builder.SourceText(1, 16, 1))
	detail := builder.AddStatementDetail(model.StatementDetail{Operands: builder.AddOperandRange([]model.OperandID{target, value})})
	id := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(source))), Command: builder.Intern("SETVAR"), Detail: detail})
	reader := builder.Reader()
	view := flowir.NewModelStatementView(reader, []model.SourceFile{{ID: 1, Path: "main.erb"}})
	view.RuntimeEffects = map[flowir.RuntimeEffectKey]model.RuntimeEffect{
		{Statement: id, Family: model.RuntimeEffectNamedVariable}: {
			Statement: id, Family: model.RuntimeEffectNamedVariable, Operation: model.RuntimeEffectNamedSetVar,
			Status: model.RuntimeEffectCertified, Target: model.ActualOperand{Kind: model.ActualName, Name: "VALUE", Exact: true},
			TargetTypeKnown: true, TargetCertified: true,
		},
	}
	state := abstractEnv{"VALUE": constant(1), "OTHER": constant(0), "$CONTEXT:HAS_REF": constant(1), "$CONTEXT:REF:ALIAS": constant(1), "$ARRAY:ALIAS:0": constant(1), "$ARRAY:ALIAS:1": constant(2)}
	if !TransferBuiltinAbstractStateIR(flowir.Statement{Model: view, ID: uint32(id)}, MapStateView{Values: state}) {
		t.Fatal("SETVAR transfer was not handled")
	}
	if value := state["VALUE"]; !value.IsConstant() || value.Min != 0 {
		t.Fatalf("VALUE = %#v", value)
	}
	if value := state["OTHER"]; !value.IsConstant() || value.Min != 0 {
		t.Fatalf("OTHER = %#v", value)
	}
	if _, ok := state["$ARRAY:ALIAS:0"]; ok {
		t.Fatal("SETVAR retained a possible REF alias")
	}
	if value := state["$ARRAY:ALIAS:1"]; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("SETVAR changed a disjoint REF element: %#v", value)
	}
	if value := state["RESULT"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("RESULT = %#v", value)
	}
}

func TestNamedSetterTransferInvalidatesOnlyExactTargetForDynamicValue(t *testing.T) {
	source := `SETVAR "VALUE", OTHER`
	builder := model.NewIRBuilder([]string{source})
	target := builder.AddOperand(builder.SourceText(1, 7, 7))
	value := builder.AddOperand(builder.SourceText(1, 16, 5))
	detail := builder.AddStatementDetail(model.StatementDetail{Operands: builder.AddOperandRange([]model.OperandID{target, value})})
	id := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(source))), Command: builder.Intern("SETVAR"), Detail: detail})
	reader := builder.Reader()
	sourceFile := model.SourceFile{ID: 1, Path: "main.erb", Text: source, IR: reader}
	view := flowir.NewModelStatementView(reader, []model.SourceFile{sourceFile})
	view.RuntimeEffects = map[flowir.RuntimeEffectKey]model.RuntimeEffect{{Statement: id, Family: model.RuntimeEffectNamedVariable}: {
		Statement: id, Family: model.RuntimeEffectNamedVariable, Operation: model.RuntimeEffectNamedSetVar,
		Target: model.ActualOperand{Kind: model.ActualName, Name: "VALUE", Exact: true}, TargetTypeKnown: true, TargetCertified: true, ValueTypeKnown: true,
	}}
	state := abstractEnv{"VALUE": constant(1), "OTHER": constant(2)}
	ir := flowir.Statement{Model: view, ID: uint32(id)}
	if !TransferBuiltinAbstractStateIR(ir, MapStateView{Values: state}) {
		t.Fatal("SETVAR transfer was not handled")
	}
	if _, ok := state["VALUE"]; ok {
		t.Fatalf("dynamic SETVAR retained target: %#v", state)
	}
	if other := state["OTHER"]; !other.IsConstant() || other.Min != 2 {
		t.Fatalf("dynamic SETVAR removed unrelated fact: %#v", state)
	}
	if result := state["RESULT"]; !result.IsConstant() || result.Min != 1 {
		t.Fatalf("dynamic SETVAR result = %#v", result)
	}
}

func TestNamedSetterTransferSynchronizesCharacterAliases(t *testing.T) {
	source := `SETVAR "CFLAG:0:0", 7`
	builder := model.NewIRBuilder([]string{source})
	target := builder.AddOperand(builder.SourceText(1, 7, 11))
	value := builder.AddOperand(builder.SourceText(1, 20, 1))
	detail := builder.AddStatementDetail(model.StatementDetail{Operands: builder.AddOperandRange([]model.OperandID{target, value})})
	id := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(source))), Command: builder.Intern("SETVAR"), Detail: detail})
	reader := builder.Reader()
	view := flowir.NewModelStatementView(reader, []model.SourceFile{{ID: 1, Path: "main.erb"}})
	view.RuntimeEffects = map[flowir.RuntimeEffectKey]model.RuntimeEffect{
		{Statement: id, Family: model.RuntimeEffectNamedVariable}: {
			Statement: id, Family: model.RuntimeEffectNamedVariable, Operation: model.RuntimeEffectNamedSetVar,
			Status: model.RuntimeEffectCertified, Target: model.ActualOperand{Kind: model.ActualElement, Name: "CFLAG", Suffix: ":0:0", Exact: true},
			TargetTypeKnown: true, TargetCertified: true,
		},
	}
	state := abstractEnv{
		"TARGET":           constant(0),
		"$ARRAY:CFLAG:0":   constant(1),
		"$ARRAY:CFLAG:0:0": constant(2),
	}
	if !TransferBuiltinAbstractStateIR(flowir.Statement{Model: view, ID: uint32(id)}, MapStateView{Values: state}) {
		t.Fatal("SETVAR transfer was not handled")
	}
	for _, name := range []string{"$ARRAY:CFLAG:0", "$ARRAY:CFLAG:0:0"} {
		if value := state[name]; !value.IsConstant() || value.Min != 7 {
			t.Fatalf("%s = %#v", name, value)
		}
	}
}

func TestNamedSetterTransferInvalidatesUnknownTarget(t *testing.T) {
	state := abstractEnv{"VALUE": constant(1), "OTHER": constant(0)}
	out := transferAbstract(parseStatement(`SETVAR NAME, 0`), state)
	if len(out) != 0 {
		t.Fatalf("unknown SETVAR retained facts: %#v", out)
	}
}

func TestNamedGetterEvaluationRequiresAuthenticatedLiteralRead(t *testing.T) {
	source := `GETVAR("VALUE")`
	builder := model.NewIRBuilder([]string{source})
	statement := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(source)))})
	arena := flowir.NewExprArena()
	expression, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatal("GETVAR expression did not parse")
	}
	proof := flowcertificate.NewRuntimeProofContextWithPolicy(
		builder.Reader(), nil,
		model.SemanticResult{Globals: []model.GlobalSymbol{{
			Name:     "VALUE",
			Evidence: []model.DeclarationEvidence{{Source: "#DIM VALUE"}},
		}}},
		model.LoaderFacts{}, namedVariableTestPolicy(),
	)
	value := EvalAbstractRuntimeReaderID(arena, expression, MapStateView{
		Values: abstractEnv{
			"VALUE":                     constant(0),
			abstractEmueraEMProfileFact: constant(1),
		},
		NamePolicy: namedVariableTestPolicy(),
	}, proof, statement)
	if !value.IsConstant() || value.Min != 0 || value.Dependencies != "VALUE" {
		t.Fatalf("GETVAR value = %#v", value)
	}
}
