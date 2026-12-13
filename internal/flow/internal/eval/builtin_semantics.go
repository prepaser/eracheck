package eval

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func evalSymbolBuiltin(name string, args []flowvalue.Value, values flowstate.Reader) (flowvalue.Value, bool) {
	switch name {
	case "ISDEFINED":
		return evalIsDefinedBuiltin(args, values), true
	case "EXISTFUNCTION":
		return evalExistFunctionBuiltin(args, values), true
	case "EXISTMETH":
		return evalExistMethBuiltin(args, values), true
	case "EXISTVAR":
		return evalExistVarBuiltin(args, values), true
	}
	return flowvalue.Unknown(), false
}

func evalExistVarBuiltin(args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	if profile, _ := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); !profile.IsConstant() || profile.Min != 1 {
		return flowvalue.Interval(0, 31)
	}
	if value, ok := values.LookupFact(flowstate.NewFactKey(flowvalue.AbstractExistVarPrefix + pkpolicy.OrdinalIgnoreCaseFold(args[0].Text))); ok {
		return value
	}
	return flowvalue.Interval(0, 31)
}

func evalIsDefinedBuiltin(args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	name, _ := flowstate.ReaderIdentifierPolicy(values).NormalizeLiteral(pkpolicy.NameVariables, args[0].Text)
	if name == "" {
		return flowvalue.Interval(0, 1)
	}
	if value, ok := values.LookupFact(flowstate.NewFactKey("$ISDEFINED:" + name)); ok {
		return value
	}
	return flowvalue.Interval(0, 1)
}

func evalExistFunctionBuiltin(args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	if len(args) < 1 || len(args) > 2 || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	prefix := "$EXISTFUNCTION:"
	if len(args) == 2 {
		if !args[1].IsConstant() {
			return flowvalue.Unknown()
		}
		if args[1].Min != 0 {
			prefix = "$EXISTFUNCTION_CI:"
		}
	}
	target := args[0].Text
	if prefix == "$EXISTFUNCTION_CI:" {
		target = pkpolicy.InvariantUpper(target)
	}
	if value, ok := values.LookupFact(flowstate.NewFactKey(prefix + target)); ok {
		return value
	}
	return flowvalue.Interval(0, 3)
}

func evalExistMethBuiltin(args []flowvalue.Value, values flowstate.Reader) flowvalue.Value {
	if len(args) != 1 || args[0].Kind != flowvalue.StringValue {
		return flowvalue.Unknown()
	}
	if value, ok := values.LookupFact(flowstate.NewFactKey("$EXISTMETH:" + args[0].Text)); ok {
		return value
	}
	return flowvalue.Interval(0, 3)
}
