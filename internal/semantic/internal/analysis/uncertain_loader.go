package analysis

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type uncertainLoaderLocal struct{ owner, name string }

func (a *projectAnalyzer) loaderNamesComplete() bool {
	return a.sourceContentsComplete && !a.uncertainLoaderOpaque
}

func sourceHasDefine(source string) bool {
	for source != "" {
		line, rest, _ := strings.Cut(source, "\n")
		line = strings.TrimLeft(line, " \t\u3000")
		if len(line) >= len("#DEFINE") && strings.EqualFold(line[:len("#DEFINE")], "#DEFINE") &&
			(len(line) == len("#DEFINE") || strings.HasPrefix(line[len("#DEFINE"):], " ") || strings.HasPrefix(line[len("#DEFINE"):], "\t") || strings.HasPrefix(line[len("#DEFINE"):], "\u3000")) {
			return true
		}
		source = rest
	}
	return false
}

func (a *projectAnalyzer) recordUncertainLoaderSource(source model.SourceFile) {
	erh := strings.EqualFold(filepath.Ext(source.Path), ".erh")
	owner := ""
	headerOpen := false
	for _, line := range source.Lines {
		if !line.Analyze || line.Statement == 0 || line.CFGCommand != model.CFGNone {
			continue
		}
		statement := source.StatementAt(line.Statement)
		at := model.Location{File: source.Path, Line: int(line.Line), Column: 1}
		if statement.Kind == model.StatementFunction {
			owner = a.names.FunctionDefinitionOrFunction(statement.Name)
			headerOpen = true
			record, recordOK := source.IR.Statement(line.Statement)
			detail, detailOK := source.IR.StatementDetail(record.Detail)
			header, headerOK := source.IR.FunctionHeader(detail.Function)
			if !recordOK || !detailOK || !headerOK || owner == "" || !a.names.FunctionDefinitionKnown(statement.Name) || header.Error != "" {
				a.uncertainLoaderOpaque = true
				continue
			}
			a.symbols.MarkAmbiguous(owner)
			a.uncertainLoaderHeaders = append(a.uncertainLoaderHeaders, model.FunctionSymbol{
				Name: owner, At: at, File: source.ID, Header: cloneFunctionHeader(header), Ambiguous: true,
			})
			continue
		}
		if statement.Kind != model.StatementDirective {
			headerOpen = false
			continue
		}
		if !erh && !headerOpen {
			continue
		}
		record, ok := source.IR.Statement(line.Statement)
		if !ok {
			a.uncertainLoaderOpaque = true
			continue
		}
		declaration, ok := readDeclaration(source.IR, record)
		if !ok {
			if strings.EqualFold(statement.Command, "#DIM") || strings.EqualFold(statement.Command, "#DIMS") {
				a.uncertainLoaderOpaque = true
			}
			continue
		}
		if declaration.Name != "" {
			if erh || declaration.Has(model.DeclarationGlobal) || declaration.Has(model.DeclarationCharaData) {
				a.uncertainLoaderGlobals = append(a.uncertainLoaderGlobals, declaration.Name)
			} else if owner != "" {
				a.uncertainLoaderLocals = append(a.uncertainLoaderLocals, uncertainLoaderLocal{owner: owner, name: declaration.Name})
			}
		}
		var parameters []model.FunctionParameter
		add := func(expression string) bool {
			if expression != "" {
				parameters = append(parameters, model.FunctionParameter{Default: expression})
			}
			return true
		}
		declaration.EachDimension(add)
		declaration.EachInitializer(add)
		add(declaration.Size)
		if len(parameters) != 0 {
			a.uncertainLoaderHeaders = append(a.uncertainLoaderHeaders, model.FunctionSymbol{
				Name: owner, At: at, File: source.ID, Header: model.FunctionHeader{Parameters: parameters}, Ambiguous: true,
			})
		}
	}
}

func (a *projectAnalyzer) applyUncertainSourceDeclarations() {
	for _, name := range a.uncertainLoaderGlobals {
		a.symbols.MarkConditionalGlobal(name)
	}
	for _, local := range a.uncertainLoaderLocals {
		a.symbols.MarkConditionalLocal(local.owner, local.name)
	}
}
