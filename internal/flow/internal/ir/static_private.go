package ir

import (
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"sort"
	"strconv"
	"strings"
)

func StaticPrivateNames(ir Statement) ([]string, bool) {
	if ir.Model == nil {
		return nil, false
	}
	source, ok := ir.Model.SourceFile(ir.Location().File)
	if !ok || source.DecodingAmbiguous || source.SourceSetAmbiguous {
		return nil, false
	}
	id := model.StatementID(ir.Index())
	position := sort.Search(len(source.Functions), func(i int) bool { return source.Functions[i].Statements.End > id })
	if position >= len(source.Functions) || id < source.Functions[position].Statements.Start {
		return nil, false
	}
	header := source.Functions[position].Header
	key := struct {
		function modelFunctionSourceKey
		policy   string
	}{modelFunctionSourceKey{file: ir.Model.SourceByPath[source.Path], header: header}, ir.NamePolicy().Revision()}
	if ir.Model.staticPrivateNames != nil {
		if cached, ok := ir.Model.staticPrivateNames.Load(key); ok {
			result := cached.(staticPrivateScope)
			return result.names, result.known
		}
	}
	_, r, ok := ir.Model.FunctionSourceRange(source.Path, header)
	if !ok {
		return nil, false
	}
	names, known := staticPrivateNamesInRange(ir, source.Lines[r.Start:r.End], source.IR)
	if ir.Model.staticPrivateNames != nil {
		ir.Model.staticPrivateNames.Store(key, staticPrivateScope{names, known})
	}
	return names, known
}

type staticPrivateScope struct {
	names []string
	known bool
}

func staticPrivateNamesInRange(ir Statement, lines []model.SourceLine, reader model.IRReader) ([]string, bool) {
	names, seen := []string(nil), map[string]bool{}
	for _, line := range lines {
		if line.Ambiguous {
			return nil, false
		}
		if !line.Analyze || line.Statement == 0 {
			continue
		}
		record := reader.StatementRef(line.Statement)
		if record == nil {
			return nil, false
		}
		command := reader.Symbol(record.Command)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		detail, ok := reader.StatementDetail(record.Detail)
		decl, declared := reader.Declaration(detail.Declaration)
		name, valid := ir.NamePolicy().Normalize(pkpolicy.NameVariables, decl.Name)
		if !ok || !declared || !decl.Recognized || decl.Ambiguous || decl.UnexpectedSource || decl.RepeatedModifiers != 0 || !valid || name == "" || seen[name] || line.ConditionalDepth != 0 || record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0 {
			return nil, false
		}
		seen[name] = true
		if !decl.Has(model.DeclarationDynamic | model.DeclarationRef | model.DeclarationConst | model.DeclarationGlobal | model.DeclarationCharaData) {
			names = append(names, name)
		}
	}
	return names, true
}

func LiteralCharacterCallCannotReenter(ir Statement, target string, authority *graph.CFGAuthority) bool {
	if ir.Model == nil || len(ir.Model.Sources) == 0 {
		return false
	}
	name, ok := ir.NamePolicy().Normalize(pkpolicy.NameFunctions, target)
	if !ok {
		return false
	}
	key := struct {
		name, revision string
		authority      *graph.CFGAuthority
	}{name, ir.NamePolicy().Revision(), authority}
	snapshot := authority != nil && authority.Valid() && authority.Catalog() != nil && authority.Catalog().HasPrivateSnapshot()
	if snapshot && ir.Model.staticCharacterCalls != nil {
		if cached, ok := ir.Model.staticCharacterCalls.Load(key); ok {
			return authority.Valid() && cached.(bool)
		}
	}
	result := literalCharacterCallCannotReenter(ir, target, name)
	if snapshot && !authority.Valid() {
		return false
	}
	if snapshot && ir.Model.staticCharacterCalls != nil {
		ir.Model.staticCharacterCalls.Store(key, result)
	}
	return result
}

func literalCharacterCallCannotReenter(ir Statement, target, name string) bool {
	if index := ir.Model.staticCandidates; index != nil && index.policy == ir.NamePolicy() {
		candidate, found := index.byName[name]
		if !found || candidate.file < 0 {
			return false
		}
		source := ir.Model.Sources[candidate.file]
		function := source.Functions[candidate.function]
		return index.policy.Equal(pkpolicy.NameFunctions, source.IR.Symbol(function.Name), target) && staticCharacterFunctionSafe(ir, source, function.Header)
	}
	return scanStaticCharacterFunctions(ir, target)
}

func scanStaticCharacterFunctions(ir Statement, target string) bool {
	matched := false
	for _, source := range ir.Model.Sources {
		if uncertainStaticSource(source) {
			return false
		}
		for _, function := range source.Functions {
			if !ir.NamePolicy().Equal(pkpolicy.NameFunctions, source.IR.Symbol(function.Name), target) {
				continue
			}
			if matched {
				return false
			}
			matched = true
			if !staticCharacterFunctionSafe(ir, source, function.Header) {
				return false
			}
		}
	}
	return matched
}

func uncertainStaticSource(source model.SourceFile) bool {
	return source.DecodingAmbiguous || source.SourceSetAmbiguous || source.LoaderEffectsOpaque
}

type staticFunctionIndex struct {
	policy pkpolicy.NamePolicy
	byName map[string]staticCandidate
}

func (index *staticFunctionIndex) add(symbol string, file, position int) {
	name, ok := index.policy.Normalize(pkpolicy.NameFunctions, symbol)
	if !ok {
		return
	}
	if _, duplicate := index.byName[name]; duplicate {
		index.byName[name] = staticCandidate{file: -1}
		return
	}
	index.byName[name] = staticCandidate{file, position}
}

type staticCandidate struct {
	file, function int
}

func staticCharacterFunctionSafe(ir Statement, source model.SourceFile, header model.StatementID) bool {
	_, parameters, valid := pksyntax.SignatureHeader(strings.TrimSpace(source.StatementAt(header).Text))
	if !valid || strings.TrimSpace(parameters) != "" {
		return false
	}
	_, bounds, ok := ir.Model.FunctionSourceRange(source.Path, header)
	if !ok {
		return false
	}
	for _, line := range source.Lines[bounds.Start:bounds.End] {
		if line.Ambiguous || line.ConditionalDepth != 0 {
			return false
		}
		if !line.Analyze || line.Statement == 0 {
			continue
		}
		st := source.StatementAt(line.Statement)
		switch st.Command {
		case "RETURN":
			if strings.TrimSpace(st.Operands) != "" {
				return false
			}
		case "SWAPCHARA", "DELCHARA":
			parts := strings.Split(st.Operands, ",")
			if st.Command == "SWAPCHARA" && len(parts) != 2 {
				return false
			}
			for _, part := range parts {
				if _, err := strconv.Atoi(strings.TrimSpace(part)); err != nil {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
