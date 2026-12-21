package ir

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
)

func statementFunction(ir Statement) (model.FunctionRange, bool) {
	if ir.Model == nil {
		return model.FunctionRange{}, false
	}
	source, ok := ir.Model.SourceFile(ir.Location().File)
	if !ok {
		return model.FunctionRange{}, false
	}
	index := source.FunctionIndex(model.StatementID(ir.Index()))
	if index < 0 {
		return model.FunctionRange{}, false
	}
	return source.Functions[index], true
}

func StatementFunctionIdentity(ir Statement) string {
	function, ok := statementFunction(ir)
	if !ok {
		return ""
	}
	header := ir.Model.Reader.StatementRef(function.Header)
	if header == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d:%s", ir.Location().File, header.Location.Line, ir.Model.Reader.Text(header.Text))
}

func StatementFunctionOwner(ir Statement) string {
	function, ok := statementFunction(ir)
	if !ok {
		return ""
	}
	return ir.Model.Reader.Symbol(function.Name)
}
