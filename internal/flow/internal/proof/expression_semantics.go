package proof

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"github.com/prepaser/eracheck/internal/model"
)

func modelFunctionSignature(f flowir.Function) model.FunctionSignature {
	return model.FunctionSignature{
		Names: f.ParamNames, Dimensions: f.ParamDims, Strings: f.ParamStrings,
		TypeKnown: f.ParamTypeKnown, Refs: f.ParamRefs, Optional: f.ParamOptional, BindingUnknown: f.ParamBindingUnknown,
	}
}

func modelValueDeclaration(declaration flowir.LocalDecl) model.ValueDeclaration {
	return model.ValueDeclaration{
		Dimensions: declaration.Dims, String: declaration.String, Character: declaration.Character, Ref: declaration.Ref,
		Constant: declaration.Constant, UnknownArray: declaration.UnknownArray,
	}
}
