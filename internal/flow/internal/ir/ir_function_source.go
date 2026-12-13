package ir

import (
	"sort"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// modelFunctionSourceKey and modelFunctionSourceRange index source rows for
// the IR view. They are independent of summary solving.
type modelFunctionSourceKey struct {
	file   int
	header model.StatementID
}

type modelFunctionSourceRange struct {
	Start, End          int `json:"-"`
	HeaderLine          int `json:"-"`
	valid               bool
	stringArrayEvidence bool
	hasStringRef        bool
	nonRefStringArrays  map[string]bool
}

func indexModelFunctionSourceRanges(source model.SourceFile, sourceIndex int, ranges map[modelFunctionSourceKey]modelFunctionSourceRange) {
	functionCounts := make(map[model.StatementID]int, len(source.Functions))
	for _, function := range source.Functions {
		functionCounts[function.Header]++
	}
	rowByHeader := make(map[model.StatementID]int, len(source.Functions))
	rowCounts := make(map[model.StatementID]int, len(source.Functions))
	for index, line := range source.Lines {
		if functionCounts[line.Statement] == 0 {
			continue
		}
		rowByHeader[line.Statement] = index
		rowCounts[line.Statement]++
	}
	for index, function := range source.Functions {
		key := modelFunctionSourceKey{file: sourceIndex, header: function.Header}
		rangeInfo := modelFunctionSourceRange{}
		if function.Header != 0 && functionCounts[function.Header] == 1 && rowCounts[function.Header] == 1 {
			headerRow := rowByHeader[function.Header]
			end := len(source.Lines)
			valid := true
			if index+1 < len(source.Functions) {
				nextHeader := source.Functions[index+1].Header
				if functionCounts[nextHeader] != 1 || rowCounts[nextHeader] != 1 {
					valid = false
				} else {
					end = rowByHeader[nextHeader]
					valid = end > headerRow
				}
			}
			if valid && end > headerRow {
				rangeInfo = modelFunctionSourceRange{
					Start: headerRow + 1, End: end,
					HeaderLine: int(source.Lines[headerRow].Line), valid: true,
				}
			}
		}
		ranges[key] = rangeInfo
	}
}

func indexModelStringArrayDeclarations(source model.SourceFile, sourceIndex int, ranges map[modelFunctionSourceKey]modelFunctionSourceRange, policy pkpolicy.NamePolicy) bool {
	if source.DecodingAmbiguous || source.SourceSetAmbiguous || !policy.ForSourceNamesKnown() {
		return false
	}
	var previousEnd model.StatementID
	for _, function := range source.Functions {
		if function.Header == 0 || function.Statements.Start != function.Header || function.Statements.End <= function.Header || function.Statements.Start < previousEnd {
			return false
		}
		previousEnd = function.Statements.End
	}
	for _, function := range source.Functions {
		key := modelFunctionSourceKey{file: sourceIndex, header: function.Header}
		info := ranges[key]
		if !info.valid {
			continue
		}
		seen := map[string]bool{}
		info.stringArrayEvidence = true
		for _, line := range source.Lines[info.Start:info.End] {
			if line.Ambiguous {
				info.stringArrayEvidence = false
				break
			}
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			record := source.IR.StatementRef(line.Statement)
			if record == nil {
				info.stringArrayEvidence = false
				break
			}
			command := source.IR.Symbol(record.Command)
			if command != "#DIM" && command != "#DIMS" {
				continue
			}
			detail, ok := source.IR.StatementDetail(record.Detail)
			declaration, declared := source.IR.Declaration(detail.Declaration)
			name := StateName(policy, pkpolicy.NameVariables, declaration.Name)
			if !ok || !declared || !declaration.Recognized || declaration.UnexpectedSource || declaration.RepeatedModifiers != 0 || name == "" || IsQualifiedLocalName(name) || seen[name] || line.ConditionalDepth != 0 || record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0 {
				info.stringArrayEvidence = false
				break
			}
			seen[name] = true
			if command != "#DIMS" {
				continue
			}
			if declaration.Has(model.DeclarationRef) {
				info.hasStringRef = true
				continue
			}
			if declaration.DimensionCount <= 1 && !declaration.Has(model.DeclarationConst|model.DeclarationCharaData|model.DeclarationGlobal) {
				if info.nonRefStringArrays == nil {
					info.nonRefStringArrays = map[string]bool{}
				}
				info.nonRefStringArrays[name] = true
			}
		}
		ranges[key] = info
	}
	return true
}

func (v *ModelStatementView) WithCompleteStringArrayEvidence(complete bool) *ModelStatementView {
	if v == nil {
		return nil
	}
	copy := *v
	copy.stringArraySourcesComplete = complete
	return &copy
}

func (ir Statement) HasDistinctLocalStringArray(name string) bool {
	if ir.Model == nil || !ir.Model.stringArraySourcesComplete || IsQualifiedLocalName(name) || !ir.NamePolicy().ForSourceNamesKnown() {
		return false
	}
	index, ok := ir.Model.SourceByPath[ir.Location().File]
	if !ok || index < 0 || index >= len(ir.Model.Sources) || !ir.Model.stringArrayRangesValid[index] {
		return false
	}
	source := ir.Model.Sources[index]
	id := model.StatementID(ir.Index())
	position := sort.Search(len(source.Functions), func(i int) bool { return source.Functions[i].Statements.End > id })
	if position >= len(source.Functions) || id < source.Functions[position].Statements.Start {
		return false
	}
	function := source.Functions[position]
	info := ir.Model.FunctionRanges[modelFunctionSourceKey{file: index, header: function.Header}]
	return info.valid && info.stringArrayEvidence && !info.hasStringRef && info.nonRefStringArrays[StateName(ir.NamePolicy(), pkpolicy.NameVariables, name)]
}
