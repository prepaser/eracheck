package eval

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/contracts"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func validBuiltinResultContractForEngine(c contracts.BuiltinResultContract, name string, count int, engine string) bool {
	switch c.Arity {
	case contracts.BuiltinResultContractArity:
		return validBuiltinMethodCallCountForEngine(name, count, engine)
	case contracts.BuiltinResultRangeArity:
		return count >= c.MinArgs && (c.MaxArgs < 0 || count <= c.MaxArgs)
	default:
		return false
	}
}

func exactMethodResultForEngine(name string, count int, engine string) (flowvalue.Value, bool) {
	if name == "SETVAR" || name == "VARSETEX" {
		return flowvalue.Unknown(), false
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || !validBuiltinResultContractForEngine(spec.ExactResult, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	return flowvalue.Interval(spec.ExactResult.ValueMin, spec.ExactResult.ValueMax), true
}

func exactMethodResultForState(name string, count int, state flowstate.Reader) (flowvalue.Value, bool) {
	if !BuiltinAvailableInState(name, state) {
		return flowvalue.Unknown(), false
	}
	return exactMethodResultForEngine(name, count, stateBuiltinEngine(state))
}

func boundedBuiltinResultForEngine(name string, count int, engine string) (flowvalue.Value, bool) {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || !validBuiltinResultContractForEngine(spec.BoundedResult, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	result := spec.BoundedResultForArity(count)
	if !validBuiltinResultContractForEngine(result, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	return flowvalue.Interval(result.ValueMin, result.ValueMax), true
}

func boundedBuiltinResultForState(name string, count int, state flowstate.Reader) (flowvalue.Value, bool) {
	if !BuiltinAvailableInState(name, state) {
		return flowvalue.Unknown(), false
	}
	return boundedBuiltinResultForEngine(name, count, stateBuiltinEngine(state))
}

func stateBuiltinEngine(state flowstate.Reader) string {
	switch flowcertificate.KernelProofProfile(state) {
	case pkvalue.EngineEmueraEM:
		return "emuera-em"
	case pkvalue.EngineEmuera1824:
		return "emuera-1824"
	default:
		return "common"
	}
}

func BuiltinAvailableInState(name string, state flowstate.Reader) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return false
	}
	if state != nil {
		if disabled, present := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + flowir.Key(name))); present && disabled.IsConstant() {
			return false
		}
	}
	return flowir.BuiltinSemanticsAvailableForKind(spec, stateBuiltinEngine(state), contracts.BuiltinMethod)
}

func abstractEvaluatorHandler(family contracts.BuiltinEvaluatorFamily) builtinAbstractEvaluator {
	switch family {
	case contracts.BuiltinEvaluatorSymbol:
		return evalAbstractSymbolBuiltin
	case contracts.BuiltinEvaluatorConversion:
		return evalAbstractConversionBuiltinHandler
	case contracts.BuiltinEvaluatorString:
		return evalAbstractStringBuiltinHandler
	case contracts.BuiltinEvaluatorNumeric:
		return evalAbstractNumericBuiltinHandler
	default:
		return nil
	}
}

func evalAbstractSymbolBuiltin(name string, args []flowvalue.Value, values flowstate.Reader, bounded flowvalue.Value, hasBound bool) flowvalue.Value {
	if result, handled := evalSymbolBuiltin(name, args, values); handled {
		return result
	}
	return evalAbstractNumericBuiltin(name, args, bounded, hasBound)
}

func evalAbstractConversionBuiltinHandler(name string, args []flowvalue.Value, values flowstate.Reader, _ flowvalue.Value, _ bool) flowvalue.Value {
	return evalAbstractConversionBuiltin(name, args, values)
}

func evalAbstractStringBuiltinHandler(name string, args []flowvalue.Value, values flowstate.Reader, _ flowvalue.Value, _ bool) flowvalue.Value {
	return evalAbstractStringBuiltin(name, args, values)
}

func evalAbstractNumericBuiltinHandler(name string, args []flowvalue.Value, _ flowstate.Reader, bounded flowvalue.Value, hasBound bool) flowvalue.Value {
	return evalAbstractNumericBuiltin(name, args, bounded, hasBound)
}
