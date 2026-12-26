package frontend

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func markUncertainStructure(source model.SourceFile) {
	function := 0
	for _, line := range source.Lines {
		for function < len(source.Functions) && line.Statement >= source.Functions[function].Statements.End {
			function++
		}
		if !line.Analyze || function == len(source.Functions) || line.Statement < source.Functions[function].Statements.Start {
			continue
		}
		record := source.IR.StatementRef(line.Statement)
		if line.DeclarationFree && line.ConditionalDepth == 0 && !source.SourceSetAmbiguous && record != nil && source.IR.Symbol(record.Command) == "PRINTL" && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) == 0 {
			continue
		}
		fn := &source.Functions[function]
		if line.ConditionalDepth != 0 || line.Ambiguous {
			fn.FlowUncertain, fn.StructureUncertain = true, true
			continue
		}
		if record == nil || record.Flags&(model.StatementUncertainOperands|model.StatementSyntaxInvalid) == 0 {
			continue
		}
		fn.FlowUncertain = true
		if record.Block.Kind != model.BlockNone || statementAffectsStructure(*record, source.IR.Symbol(record.Command)) {
			fn.StructureUncertain = true
		}
	}
}

// CheckStructure reports only structural errors that are unambiguous from the
// frontend annotations. It intentionally does not inspect expressions or
// infer control flow; deeper stages own those checks.
func CheckStructure(project model.Project, localFlow bool) []model.DiagnosticCandidate {
	var candidates []model.DiagnosticCandidate
	for _, source := range project.SourceView() {
		if !strings.EqualFold(filepath.Ext(source.Path), ".erb") {
			continue
		}
		var unsafe []bool
		var ignored statementRanges
		function := 0
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 || line.Ambiguous || line.ConditionalDepth != 0 || line.CFGCommand != model.CFGNone {
				continue
			}
			for function < len(source.Functions) && line.Statement >= source.Functions[function].Statements.End {
				function++
			}
			if function == len(source.Functions) || line.Statement < source.Functions[function].Statements.Start || localFlow && !source.Functions[function].StructureUncertain {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			at := model.Location{File: source.Path, Line: int(line.Line), Column: 1}
			annotation := record.Block
			if !annotation.Recovered || blockName(annotation.Kind) == "" {
				continue
			}
			if unsafe == nil {
				unsafe, ignored = shallowStructureSuppression(source)
			}
			if unsafe[function] || ignored.contains(line.Statement) {
				continue
			}
			switch annotation.Role {
			case model.BlockRoleOpen:
				candidates = append(candidates, model.DiagnosticCandidate{
					At: at, Code: "ERA023", Message: "unclosed " + blockName(annotation.Kind) + " block",
				})
			case model.BlockRoleBranch:
				code, message := normalizedBranchError(source.IR.Symbol(record.Command))
				if code != "" {
					candidates = append(candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
				}
			case model.BlockRoleClose:
				if expected := blockName(annotation.Kind); expected != "" {
					candidates = append(candidates, model.DiagnosticCandidate{
						At: at, Code: "ERA022", Message: "unexpected terminator for " + expected,
					})
				}
			}
		}
	}
	return candidates
}

type statementRange struct {
	start model.StatementID
	end   model.StatementID
}

func (r statementRange) contains(id model.StatementID) bool {
	return id >= r.start && id <= r.end
}

type statementRanges []statementRange

func (rs *statementRanges) add(r statementRange) {
	if len(*rs) == 0 {
		*rs = append(*rs, r)
		return
	}
	last := &(*rs)[len(*rs)-1]
	if r.start <= last.end || (last.end != ^model.StatementID(0) && r.start == last.end+1) {
		if r.end > last.end {
			last.end = r.end
		}
		return
	}
	*rs = append(*rs, r)
}

func (rs statementRanges) contains(id model.StatementID) bool {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].start >= id })
	if i < len(rs) && rs[i].start == id {
		return true
	}
	return i > 0 && rs[i-1].contains(id)
}

func shallowStructureSuppression(source model.SourceFile) ([]bool, statementRanges) {
	unsafe := make([]bool, len(source.Functions))
	lineIndex := make(map[model.StatementID]int, len(source.Lines))
	prefixBad := make([]int, len(source.Lines)+1)
	recoveredOpen := make([]model.StatementID, len(source.Functions))
	function := 0
	for i, line := range source.Lines {
		if line.Statement != 0 {
			lineIndex[line.Statement] = i
		}
		prefixBad[i+1] = prefixBad[i]
		for function < len(source.Functions) && line.Statement >= source.Functions[function].Statements.End {
			function++
		}
		if function == len(source.Functions) || line.Statement < source.Functions[function].Statements.Start {
			continue
		}
		if line.ConditionalDepth != 0 || line.CFGCommand != model.CFGNone {
			unsafe[function] = true
		}
		record, ok := source.IR.Statement(line.Statement)
		ambiguousStructure := ok && line.Ambiguous && record.Block.Kind != model.BlockNone
		if ambiguousStructure {
			unsafe[function] = true
		}
		if ok && statementAffectsStructure(record, source.IR.Symbol(record.Command)) {
			unsafe[function] = true
		}
		if ok && record.Block.Recovered && record.Block.Role == model.BlockRoleOpen && blockName(record.Block.Kind) != "" && recoveredOpen[function] == 0 {
			recoveredOpen[function] = line.Statement
		}
		if line.ConditionalDepth != 0 || line.CFGCommand != model.CFGNone || ambiguousStructure || ok && statementAffectsStructure(record, source.IR.Symbol(record.Command)) || ok && record.Block.Recovered {
			prefixBad[i+1]++
		}
	}
	var ignored statementRanges
	for _, line := range source.Lines {
		if line.Statement == 0 {
			continue
		}
		record, ok := source.IR.Statement(line.Statement)
		if !ok || record.Block.Role != model.BlockRoleOpen || blockName(record.Block.Kind) != "" {
			continue
		}
		fn := source.FunctionIndex(line.Statement)
		if fn < 0 || !pairedUnsupportedBlock(source, fn, line.Statement, record.Block, lineIndex, prefixBad, recoveredOpen[fn]) {
			if fn >= 0 {
				unsafe[fn] = true
			}
			continue
		}
		ignored.add(statementRange{start: line.Statement, end: record.Block.Pair})
	}
	for _, line := range source.Lines {
		if line.Statement == 0 {
			continue
		}
		record, ok := source.IR.Statement(line.Statement)
		if !ok || record.Block.Kind == model.BlockNone || blockName(record.Block.Kind) != "" || ignored.contains(line.Statement) {
			continue
		}
		if fn := source.FunctionIndex(line.Statement); fn >= 0 {
			unsafe[fn] = true
		}
	}
	return unsafe, ignored
}

func statementAffectsStructure(record model.StatementRecord, command string) bool {
	if record.Flags&model.StatementFlowInvalid != 0 {
		return true
	}
	if record.Flags&model.StatementSyntaxInvalid == 0 {
		return false
	}
	if record.Block.Kind != model.BlockNone {
		return true
	}
	switch strings.ToUpper(command) {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
		"FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "TRYCCALL", "CATCH", "ENDCATCH":
		return true
	default:
		return false
	}
}

func pairedUnsupportedBlock(source model.SourceFile, function int, openID model.StatementID, open model.BlockAnnotation, lineIndex map[model.StatementID]int, prefixBad []int, recoveredOpen model.StatementID) bool {
	if recoveredOpen != 0 && recoveredOpen < openID {
		return false
	}
	if open.Recovered || open.Pair == 0 || source.FunctionIndex(open.Pair) != function {
		return false
	}
	close, ok := source.IR.Statement(open.Pair)
	if !ok || close.Block.Kind != open.Kind || close.Block.Role != model.BlockRoleClose || close.Block.Recovered || close.Block.Pair != openID {
		return false
	}
	start, startOK := lineIndex[openID]
	end, endOK := lineIndex[open.Pair]
	if !startOK || !endOK || start > end {
		return false
	}
	return prefixBad[end+1] == prefixBad[start]
}

func blockName(kind model.BlockKind) string {
	switch kind {
	case model.BlockIf:
		return "IF"
	case model.BlockSelect:
		return "SELECTCASE"
	case model.BlockFor:
		return "FOR"
	case model.BlockRepeat:
		return "REPEAT"
	case model.BlockWhile:
		return "WHILE"
	case model.BlockDo:
		return "DO"
	default:
		return ""
	}
}

func normalizedBranchError(command string) (string, string) {
	switch strings.ToUpper(command) {
	case "ELSE", "ELSEIF":
		return "ERA020", strings.ToUpper(command) + " without IF"
	case "CASE", "CASEELSE":
		return "ERA024", strings.ToUpper(command) + " without SELECTCASE"
	case "CATCH":
		return "ERA030", "CATCH without TRYCCALL-style command"
	default:
		return "", ""
	}
}
