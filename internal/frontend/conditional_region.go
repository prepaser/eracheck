package frontend

import (
	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (p *sourcePreprocessor) resolveConditionalRegion() bool {
	if p.builder == nil || !p.erb || p.sourceAmbiguous() || p.request.renameAmbiguous || p.source.LoaderEffectsOpaque {
		return false
	}
	start := len(p.lines) - 1
	for start > 0 && p.lines[start].Line > p.barrierOpen {
		start--
	}
	reader := p.builder.Reader()
	for before := start - 1; before >= 0; before-- {
		line := p.lines[before]
		if !line.Analyze {
			continue
		}
		record := reader.StatementRef(line.Statement)
		if record == nil || reader.Symbol(record.Command) == "SIF" {
			return false
		}
		break
	}
	for start > 0 {
		record := reader.StatementRef(p.lines[start-1].Statement)
		if record == nil {
			return false
		}
		start--
		if record.Kind == model.StatementFunction {
			break
		}
	}
	rows := make([]proofsource.GuardedLine, 0, len(p.lines)-start)
	for _, line := range p.lines[start:] {
		record, ok := reader.Statement(line.Statement)
		if line.Line < p.barrierOpen && line.GuardRole == model.GuardNone && (!line.Analyze || line.Ambiguous || line.ConditionalDepth != 0) {
			return false
		}
		if !ok || line.SIFBreak || line.Line != line.EndLine || p.source.DecodingUncertainLines[line.Line] || record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) != 0 {
			return false
		}
		guard := p.regionGuards[line.Line]
		rows = append(rows, proofsource.GuardedLine{Line: line.Line, OpenLine: guard.OpenLine, Arm: guard.Arm, Text: reader.Text(record.Text), Active: line.Analyze})
	}
	region := proofsource.GuardRegion{FullWidth: p.request.Runtime.FullWidthSpaceEnabled(), First: p.barrierOpen, Debug: p.request.Debug, Rows: rows}
	roles, ok := proofsource.ProjectConditionalRegion(p.source.Text, region)
	if !ok {
		return false
	}
	if p.guardRowsHeader != rows[0].Line || len(p.guardRows) > len(rows) {
		p.guardRowsHeader = rows[0].Line
		p.guardRows = nil
	}
	for _, row := range rows[len(p.guardRows):] {
		p.guardRows = append(p.guardRows, model.GuardRow{Line: row.Line, OpenLine: row.OpenLine, Arm: row.Arm, Text: row.Text, Active: row.Active})
	}
	stored := model.GuardRegion{First: region.First, Debug: region.Debug, Rows: p.guardRows[:len(rows)]}
	p.guardRegions = append(p.guardRegions, stored)
	for i := start; i < len(p.lines); i++ {
		line := &p.lines[i]
		role := roles[line.Line]
		if role == proofsource.GuardNone {
			continue
		}
		line.GuardRole = model.GuardRole(role)
		line.CFGCommand = model.CFGNone
		switch role {
		case proofsource.GuardAnchor:
			line.CFGCommand = model.CFGGuardAnchor
			line.Analyze = true
		case proofsource.GuardOptional:
			line.CFGCommand = model.CFGGuardOptional
			line.Analyze = true
			guard := p.regionGuards[line.Line]
			guard.State = model.TriUnknown
			if p.guardGroups == nil {
				p.guardGroups = make(map[model.SourceGuard]uint32)
			}
			if p.guardGroups[guard] == 0 {
				p.guardGroups[guard] = uint32(len(p.guardGroups) + 1)
			}
			line.GuardGroup = p.guardGroups[guard]
		case proofsource.GuardDefinite:
			line.Analyze = true
		default:
			line.Analyze = false
		}
		line.ConditionalDepth = 0
		line.Ambiguous = false
		p.builder.UpdateStatement(line.Statement, func(r *model.StatementRecord) {
			r.Flags &^= model.StatementConditionalPresence | model.StatementUncertainOperands
		})
	}
	return true
}
