package flow

import (
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func (p *projectIR) projectedBodies(bodies map[string]flowir.Body) map[string]flowir.Body {
	selected := make(map[string]flowir.Body)
	for name, body := range bodies {
		lines, included := p.cfgReportFunctions[body.Source.Path]
		if included && (lines == nil || lines[body.At.Line]) {
			selected[name] = body
		}
	}
	return selected
}

// projectedCallFree admits only operations that cannot consume a function
// summary. The complete source catalog is still used to authenticate proofs.
func (p *projectIR) projectedCallFree(bodies map[string]flowir.Body) bool {
	if p.cfgReportFunctions == nil || len(p.calls) != 0 || len(p.exprRefs) != 0 || len(p.cycleExprRefs) != 0 || len(p.formRefs) != 0 || len(p.callEvents) != 0 || len(p.globalDecls) != 0 || len(p.macros) != 0 || len(p.result.DeferredForRanges) != 0 {
		return false
	}
	for path, lines := range p.cfgReportFunctions {
		source, ok := p.sources[path]
		if !ok {
			return false
		}
		for index := 0; index < source.FunctionCount(); index++ {
			function, ok := source.Function(index)
			if !ok {
				return false
			}
			if lines != nil && !lines[function.At.Line] {
				continue
			}
			body, found := bodies[function.Name]
			if !found || body.At != function.At {
				return false
			}
		}
	}
	selected := 0
	for _, body := range bodies {
		lines, included := p.cfgReportFunctions[body.Source.Path]
		if !included || lines != nil && !lines[body.At.Line] {
			continue
		}
		selected++
		for _, line := range body.Statements(body.Source) {
			statement := line.Statement()
			if len(line.RawCachedCallNames()) != 0 || strings.ContainsAny(statement.Text, "({%@\"") {
				return false
			}
			if statement.Kind == model.StatementEmpty || statement.Kind == model.StatementDirective {
				continue
			}
			if _, ok := line.CachedAssignment(); ok {
				continue
			}
			if _, delta := line.CachedIncrement(); delta != 0 {
				continue
			}
			switch statement.Command {
			case "", "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "RETURN", "RETURNF", "SKIPDISP", "PRINTV", "PRINTL", "PRINT":
			default:
				return false
			}
		}
	}
	return selected != 0
}
