package proof

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func checkRequiredArguments(r *WorkResult, at flowir.Location, target string, args []string, f flowir.Function, allowOmitted bool) {
	addSemanticIssues(r, contracts.CheckRequiredArgumentSources(
		flowir.ModelLocation(at), target, args, f.ParamRefs, f.ParamOptional, f.ParamBindingUnknown, allowOmitted,
	))
}

type refArgumentContext struct {
	actuals  []flowir.ActualIR
	argDecls []flowir.LocalDecl
	argLocal []bool
	function flowir.Function
}

func checkRefArgumentsWithContext(r *WorkResult, at flowir.Location, target string, args []string, context refArgumentContext) {
	actuals, argDecls, argLocal, f := context.actuals, context.argDecls, context.argLocal, context.function
	for i := range f.ParamNames {
		if i >= len(f.ParamRefs) || !f.ParamRefs[i] {
			continue
		}
		source := refArgumentSource(args, i)
		addSemanticIssues(r, contracts.CheckRefArgument(
			flowir.ModelLocation(at), target, i, source,
			modelRefArgument(source, i, actuals, argDecls, argLocal), modelRefParameter(f, i),
		))
	}
}

func refArgumentSource(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

func modelRefArgument(source string, i int, actuals []flowir.ActualIR, argDecls []flowir.LocalDecl, argLocal []bool) model.Argument {
	argument := model.Argument{Source: source}
	if i < len(actuals) {
		argument.Parsed = actuals[i].Parsed
		argument.Actual = actuals[i].Value
	}
	if i < len(argLocal) {
		argument.Local = argLocal[i]
		argument.Declared = argLocal[i]
	}
	if i < len(argDecls) {
		argument.Declaration = modelValueDeclaration(argDecls[i])
	}
	return argument
}

func modelRefParameter(f flowir.Function, i int) model.RefParameter {
	parameter := model.RefParameter{}
	if i < len(f.ParamDims) {
		parameter.Dimensions = f.ParamDims[i]
	}
	if i < len(f.ParamStrings) {
		parameter.String = f.ParamStrings[i]
	}
	if i < len(f.ParamTypeKnown) {
		parameter.TypeKnown = f.ParamTypeKnown[i]
	}
	return parameter
}

func modelFunctionSignature(f flowir.Function) model.FunctionSignature {
	return model.FunctionSignature{
		Names: f.ParamNames, Dimensions: f.ParamDims, Strings: f.ParamStrings,
		TypeKnown: f.ParamTypeKnown, Refs: f.ParamRefs, Optional: f.ParamOptional,
	}
}

func modelValueDeclaration(declaration flowir.LocalDecl) model.ValueDeclaration {
	return model.ValueDeclaration{
		Dimensions: declaration.Dims, String: declaration.String, Character: declaration.Character, Ref: declaration.Ref,
		Constant: declaration.Constant, UnknownArray: declaration.UnknownArray,
	}
}
