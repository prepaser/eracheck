package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type abstractEnv = flowvalue.Env
type abstractValue = flowvalue.Value

type location = flowir.Location

const characterSlotInvalid = CharacterSlotInvalid

func classifyExactCharacterSlot(arg flowir.OperandIR, count flowvalue.Value, state flowstate.Reader) (flowvalue.Value, characterSlotClassification) {
	return ClassifyExactCharacterSlot(arg, count, state)
}

const (
	abstractEmueraEMProfileFact          = flowvalue.AbstractEmueraEMProfileFact
	abstractEmuera1824ProfileFact        = flowvalue.AbstractEmuera1824ProfileFact
	abstractCharacterArrayMetadataPrefix = flowvalue.AbstractCharacterArrayMetadataPrefix
	EffectEngine                         = contracts.EffectEngine
	BuiltinTransferResults               = contracts.BuiltinTransferResults
	BuiltinTransferMapGetKeys            = contracts.BuiltinTransferMapGetKeys
	BuiltinResourceOperationNone         = contracts.BuiltinResourceOperationNone
	BuiltinResourceMapGet                = contracts.BuiltinResourceMapGet
	BuiltinResourceMapHas                = contracts.BuiltinResourceMapHas
	BuiltinResourceMapSet                = contracts.BuiltinResourceMapSet
	BuiltinResourceMapRemove             = contracts.BuiltinResourceMapRemove
	BuiltinResourceMapSize               = contracts.BuiltinResourceMapSize
	BuiltinResourceMapClear              = contracts.BuiltinResourceMapClear
)

type BuiltinResourceOperation = contracts.BuiltinResourceOperation

func constant(value int) flowvalue.Value                  { return flowvalue.Constant(value) }
func interval(min, max int) flowvalue.Value               { return flowvalue.Interval(min, max) }
func unknown() flowvalue.Value                            { return flowvalue.Unknown() }
func stringConstant(value string) flowvalue.Value         { return flowvalue.StringConstant(value) }
func cloneEnv(values flowvalue.Env) flowvalue.Env         { return flowvalue.CloneEnv(values) }
func maxInt() int                                         { return flowir.IntMax() }
func parseStatement(source string) flowir.SyntaxStatement { return flowir.ParseStatement(source) }
func newStatementIR(at flowir.Location, source flowir.SyntaxStatement) flowir.Statement {
	return flowir.NewStatementIR(at, source)
}
func transferAbstract(source flowir.SyntaxStatement, values flowvalue.Env) flowvalue.Env {
	return transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, source), values, nil, nil, nil, false)
}
func transferAbstractWithEffects(source flowir.SyntaxStatement, values flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation) flowvalue.Env {
	return transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, source), values, effects, invocations, nil, false)
}
func abstractLookup(values flowvalue.Env, name string) (flowvalue.Value, bool) {
	return flowvalue.AbstractLookup(values, name)
}
func characterArrayMetadataValue(facts flowvalue.Env) flowvalue.Value {
	if len(facts) == 0 {
		return flowvalue.Value{}
	}
	value := flowvalue.Constant(1)
	value.Metadata = &flowvalue.AbstractValueMetadata{Facts: facts}
	return value
}
func mapStateAccess(values flowvalue.Env) flowstate.Reader { return MapStateView{Values: values} }

func mapLifecycleExactOperationResult(operation contracts.BuiltinResourceOperation, present flowvalue.Value) (flowvalue.Value, bool) {
	return flowcertificate.MapLifecycleExactOperationResult(operation, present)
}

func newOperandIR(source string) flowir.OperandIR {
	return flowir.NewOperandIRIn(flowir.NewExprArena(), source)
}

func transferAbstractIR(ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached bool) flowvalue.Env {
	transfer := StateTransfer{Plan: flowexecution.Compile(ir), Statement: ir, Effects: effects, Invocations: invocations, CallNames: callNames, Cached: cached}
	out, _ := transfer.ApplyMap(in, false, pkpolicy.NamePolicy{}, nil)
	return out
}
