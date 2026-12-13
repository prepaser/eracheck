package check

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func (a *Checker) checkBuiltinOutputReferences(ref model.ExpressionReference, name string) {
	switch name {
	case "GETNUM":
		a.checkBuiltinRefArgument(ref, 0, nil)
	case "STRJOIN":
		a.checkBuiltinRefArgument(ref, 0, nil, -1)
		a.checkBuiltinArrayRange(ref, ref.Arguments[0].Declaration, 2, 3, true)
	case "REGEXPMATCH":
		a.checkRegexpMatchOutput(ref)
	case "XML_GET", "XML_GET_BYNAME":
		a.checkXMLGetOutputRef(ref)
	case "DT_COLUMN_NAMES":
		a.checkOutputRef(ref, 2, 1, true, 1)
		a.checkDataTableColumnNamesOutput(ref)
	case "DT_SELECT":
		a.checkOutputRef(ref, 4, 3, false, 1)
	case "DT_TOXML":
		a.checkOutputRef(ref, 2, 1, true)
	case "MAP_GETKEYS":
		a.checkOutputRef(ref, 3, 1, true, 1)
	case "DT_ROW_REMOVE":
		a.checkOutputRef(ref, 3, 1, false, 1)
	case "GDRAWG":
		a.checkOptionalOutputRef(ref, 11, 10)
	case "GDRAWSPRITE":
		a.checkOptionalOutputRef(ref, 7, 6)
	}
}

func (a *Checker) checkDataTableColumnNamesOutput(ref model.ExpressionReference) {
	if len(ref.Arguments) < 1 || len(ref.Arguments) > 2 || ref.Excluded {
		return
	}
	limit := 0
	systemOutput := len(ref.Arguments) == 1 || model.TrimSyntaxSpace(ref.Arguments[1].Source, model.DefaultSyntaxPolicy()) == ""
	if !systemOutput {
		argument, pseudo := a.builtinArrayArgument(ref.Owner, ref.Arguments[1])
		declaration := argument.Declaration
		_, system := a.availableSystemVariable(ref.Owner, argument.Actual.Name)
		systemOutput = methodVariable(argument) && system && a.names.Variable(argument.Actual.Name) == "RESULTS"
		if !systemOutput {
			if pseudo || !argument.Declared || !methodVariable(argument) || declaration.Ref || declaration.Constant ||
				!declaration.String || declaration.Character || declaration.UnknownArray || len(declaration.Dimensions) != 1 {
				return
			}
			limit = declaration.Dimensions[0]
		}
	}
	if systemOutput {
		facts := a.loader.VariableSizeFacts
		bounds := facts.Bounds
		if bounds == nil {
			bounds = a.loader.VariableSizes
		}
		var known bool
		limit, known = pkcontracts.ResultsArraySize(bounds, facts.Forbidden, facts.Unknown)
		if !known {
			return
		}
	}
	if limit <= 0 {
		return
	}
	a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: ref.Statement, Site: ref.Site,
		Candidate:           model.DiagnosticCandidate{At: ref.At, Code: "ERA178", Message: fmt.Sprintf("output array for built-in method %q is shorter than the table's column count", ref.Target)},
		PreconditionBuiltin: "DT_COLUMN_NAMES", ArrayLimit: limit, Suppressed: true,
	})
}

func (a *Checker) checkXMLGetOutputRef(ref model.ExpressionReference) {
	if len(ref.Arguments) < 3 || len(ref.Arguments) > 4 {
		return
	}
	if ref.Arguments[2].ValueKnown && ref.Arguments[2].ValueString {
		stringValue := true
		a.checkBuiltinRefArgumentPolicy(ref, 2, &stringValue, false, 1)
	}
}

func (a *Checker) checkRegexpMatchOutput(ref model.ExpressionReference) {
	if len(ref.Arguments) != 4 {
		return
	}
	numeric, text := false, true
	a.checkBuiltinRefArgumentPolicy(ref, 2, &numeric, false)
	a.checkBuiltinRefArgumentPolicy(ref, 3, &text, false, 1)
}
func (a *Checker) checkOutputRef(ref model.ExpressionReference, count, index int, stringValue bool, ranks ...int) {
	if len(ref.Arguments) == count {
		a.checkBuiltinRefArgumentPolicy(ref, index, &stringValue, false, ranks...)
	}
}
func (a *Checker) checkOptionalOutputRef(ref model.ExpressionReference, count, index int) {
	if len(ref.Arguments) == count && model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) != "" {
		numeric := false
		a.checkBuiltinRefArgument(ref, index, &numeric, 2, 3)
	}
}
