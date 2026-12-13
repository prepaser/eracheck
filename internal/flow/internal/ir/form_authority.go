package ir

import (
	"fmt"
	"sort"

	"github.com/prepaser/eracheck/internal/model"
)

func StatementFunctionIdentity(ir Statement) string {
	if ir.Model == nil {
		return ""
	}
	source, ok := ir.Model.SourceFile(ir.Location().File)
	if !ok {
		return ""
	}
	index := sort.Search(len(source.Functions), func(index int) bool {
		return source.Functions[index].Statements.End > model.StatementID(ir.Index())
	})
	if index == len(source.Functions) || model.StatementID(ir.Index()) < source.Functions[index].Statements.Start {
		return ""
	}
	header := ir.Model.Reader.StatementRef(source.Functions[index].Header)
	if header == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d:%s", source.Path, header.Location.Line, ir.Model.Reader.Text(header.Text))
}

func StatementFunctionOwner(ir Statement) string {
	if ir.Model == nil {
		return ""
	}
	source, ok := ir.Model.SourceFile(ir.Location().File)
	if !ok {
		return ""
	}
	id := model.StatementID(ir.Index())
	index := sort.Search(len(source.Functions), func(index int) bool {
		return source.Functions[index].Statements.End > id
	})
	if index == len(source.Functions) || id < source.Functions[index].Statements.Start {
		return ""
	}
	return ir.Model.Reader.Symbol(source.Functions[index].Name)
}
