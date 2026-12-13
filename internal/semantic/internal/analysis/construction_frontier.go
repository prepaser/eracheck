package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) filterRuntimeChecksAfterConstructionFailure(project model.Project) {
	var zero map[model.StatementID]model.TextRef
	possible := false
	for _, check := range a.result.RuntimeChecks {
		possible = possible || check.OnConstruction && !check.Suppressed && (check.Candidate.Code == "ERA146" || check.Candidate.Code == "ERA178")
		if check.Site == 0 && check.OnConstruction && check.Candidate.Code == "ERA146" {
			if zero == nil {
				zero = make(map[model.StatementID]model.TextRef)
			}
			zero[check.Statement] = check.ConstructionOperand
		}
	}
	calls := make(map[constructionCallSite]model.TextRef)
	var parseFirst map[constructionCallSite]bool
	var parseStatements map[model.StatementID]bool
	var invalidShapes map[model.StatementID]model.ExpressionReference
	parseErrors := a.invalidIndexShapes
	if parseErrors == nil {
		parseErrors = make(map[model.Location]bool)
	}
	for _, candidate := range a.result.Candidates {
		if candidate.Code == "ERA177" || candidate.Code == "ERA178" && strings.Contains(candidate.Message, "has the wrong value type") ||
			candidate.Code == "ERA138" && strings.Contains(candidate.Message, "has no dimension") ||
			candidate.Code == "ERA159" && strings.HasPrefix(candidate.Message, "invalid operator ") {
			parseErrors[candidate.At] = true
		}
	}
	for _, ref := range a.result.Expressions {
		if ref.Site != 0 {
			key := constructionCallSite{ref.Statement, ref.Site}
			calls[key] = ref.CallText
			if a.invalidBuiltinShape(ref) {
				if invalidShapes == nil {
					invalidShapes = make(map[model.StatementID]model.ExpressionReference)
				}
				previous, found := invalidShapes[ref.Statement]
				if !found || ref.CallText.Store == previous.CallText.Store && ref.CallText.Offset < previous.CallText.Offset {
					invalidShapes[ref.Statement] = ref
				}
			}
			if (a.config.Engine == "emuera-1824" || a.config.Engine == "common") && Key(ref.Target) == "GETBIT" &&
				len(ref.Arguments) == 2 && a.names.FunctionKnown() && !a.customBuiltin(ref.Target) && !a.userFunctionMayBind(ref.Target) {
				if index, known := model.ParseIntLiteral(strings.TrimSpace(ref.Arguments[1].Source)); known && (index < 0 || index > 63) {
					if parseFirst == nil {
						parseFirst = make(map[constructionCallSite]bool)
						parseStatements = make(map[model.StatementID]bool)
					}
					parseFirst[key] = true
					parseStatements[ref.Statement] = true
				}
			}
		}
	}
	if !possible && len(parseErrors) == 0 && len(invalidShapes) == 0 {
		return
	}
	var operands map[model.StatementID][]model.TextRef
	var printStatements map[model.StatementID]bool
	parseFailed := make(map[model.StatementID]bool)
	parseFailureLocations := make(map[model.Location]bool)
	parseFailureStatements := make(map[model.Location]model.StatementID)
	if len(parseFirst) != 0 || len(invalidShapes) != 0 || len(parseErrors) != 0 {
		operands = make(map[model.StatementID][]model.TextRef)
		printStatements = make(map[model.StatementID]bool)
		for _, source := range project.SourceView() {
			for _, line := range source.Lines {
				_, invalidShape := invalidShapes[line.Statement]
				at := model.Location{File: source.Path, Line: int(line.Line), Column: 1}
				parseFailure := parseErrors[at]
				if !parseStatements[line.Statement] && !invalidShape && !parseFailure {
					continue
				}
				record, ok := source.IR.Statement(line.Statement)
				if !ok {
					continue
				}
				command := strings.TrimPrefix(source.IR.Symbol(record.Command), "DEBUG")
				printStatements[line.Statement] = contracts.ExecutionFor(command).Operation == contracts.OpPrintValue || contracts.FormattedArguments(command) || callConstructionCommand(command) || command == "CASE"
				detail, ok := source.IR.StatementDetail(record.Detail)
				if !ok {
					continue
				}
				if parseFailure && (detail.Assignment != 0 || operatorExpressionCommand(command) || contracts.FormattedArguments(command) || callConstructionCommand(command) || command == "CASE") {
					parseFailed[line.Statement] = true
					parseFailureLocations[at] = true
					parseFailureStatements[at] = line.Statement
				}
				for _, operand := range source.IR.Operands(detail.Operands) {
					operands[line.Statement] = append(operands[line.Statement], operand.Text)
				}
				for _, operand := range source.IR.Operands(detail.Evaluated) {
					operands[line.Statement] = append(operands[line.Statement], operand.Text)
				}
			}
		}
	}
	legacyParseFirst := make(map[model.StatementID]constructionCallSite)
	for key := range parseFirst {
		span := calls[key]
		sites := a.parseCallCandidates[key.statement]
		if len(sites) == 0 {
			continue
		}
		earlier := true
		for _, site := range sites {
			if span.Store != site.span.Store || uint64(span.Offset)+uint64(span.Length) >= uint64(site.span.Offset)+uint64(site.span.Length) {
				earlier = false
				break
			}
		}
		if earlier {
			previous, found := legacyParseFirst[key.statement]
			if !found || calls[previous].Offset > span.Offset {
				legacyParseFirst[key.statement] = key
			}
		}
	}
	if len(a.parseCallCandidates) != 0 {
		removed := make(map[model.DiagnosticCandidate]bool)
		for statement, sites := range a.parseCallCandidates {
			if !printStatements[statement] || len(sites) == 0 {
				continue
			}
			first := sites[0]
			for _, site := range sites[1:] {
				if site.span.Store == first.span.Store && uint64(site.span.Offset)+uint64(site.span.Length) < uint64(first.span.Offset)+uint64(first.span.Length) {
					first = site
				}
			}
			for _, site := range sites {
				if key, earlier := legacyParseFirst[statement]; earlier && calls[key].Store == site.span.Store &&
					uint64(calls[key].Offset)+uint64(calls[key].Length) < uint64(site.span.Offset)+uint64(site.span.Length) {
					removed[site.candidate] = true
					continue
				}
				if site.span.Store == first.span.Store && site.candidate != first.candidate &&
					uint64(site.span.Offset)+uint64(site.span.Length) > uint64(first.span.Offset)+uint64(first.span.Length) {
					removed[site.candidate] = true
				}
			}
		}
		candidates := a.result.Candidates[:0]
		for _, candidate := range a.result.Candidates {
			if !removed[candidate] {
				candidates = append(candidates, candidate)
			}
		}
		a.result.Candidates = candidates
	}
	if len(a.loadConstructionCandidates) != 0 && len(parseFailureLocations) != 0 {
		removed := make(map[model.DiagnosticCandidate]bool)
		for at := range parseFailureLocations {
			for _, candidate := range a.loadConstructionCandidates[at] {
				_, legacyFirst := legacyParseFirst[parseFailureStatements[at]]
				if a.config.Engine == "emuera-1824" && legacyFirst && strings.Contains(candidate.Message, `"GETBIT"`) {
					continue
				}
				removed[candidate] = true
			}
		}
		candidates := a.result.Candidates[:0]
		for _, candidate := range a.result.Candidates {
			if !removed[candidate] {
				candidates = append(candidates, candidate)
			}
		}
		a.result.Candidates = candidates
	}
	within := a.constructionCallsAfterDivision(project, zero)
	type failure struct {
		span model.TextRef
		site uint32
	}
	failed := make(map[model.StatementID]failure)
	for statement, span := range zero {
		failed[statement] = failure{span: span}
	}
	for _, check := range a.result.RuntimeChecks {
		if !check.OnConstruction || check.Suppressed || check.Site == 0 || check.Candidate.Code != "ERA178" {
			continue
		}
		key := constructionCallSite{check.Statement, check.Site}
		span := calls[key]
		if span.Length == 0 {
			continue
		}
		previous, exists := failed[check.Statement]
		if a.config.Engine == "emuera-1824" && exists && printStatements[check.Statement] &&
			parseFirst[constructionCallSite{check.Statement, previous.site}] && !parseFirst[key] {
			continue
		}
		if a.config.Engine == "emuera-1824" && parseFirst[key] && exists {
			if printStatements[check.Statement] && (previous.site == 0 || !parseFirst[constructionCallSite{check.Statement, previous.site}]) {
				failed[check.Statement] = failure{span: span, site: check.Site}
				continue
			}
			for _, operand := range operands[check.Statement] {
				if containedCallSpan(operand, span) && containedCallSpan(operand, previous.span) {
					failed[check.Statement] = failure{span: span, site: check.Site}
					break
				}
			}
			if failed[check.Statement].site == check.Site {
				continue
			}
		}
		if operand, exists := zero[check.Statement]; exists &&
			(within[key] || span == operand || span.Store == operand.Store && uint64(span.Offset) >= uint64(operand.Offset)+uint64(operand.Length)) {
			continue
		}
		if !exists || previous.span.Length == 0 || previous.span.Store == span.Store &&
			uint64(span.Offset)+uint64(span.Length) < uint64(previous.span.Offset)+uint64(previous.span.Length) {
			failed[check.Statement] = failure{span: span, site: check.Site}
		}
	}
	ambiguous := make(map[model.StatementID]bool)
	parseBeforeShape := make(map[model.StatementID]constructionCallSite)
	for key := range parseFirst {
		shape, exists := invalidShapes[key.statement]
		span := calls[key]
		if !exists || !printStatements[key.statement] || span.Store != shape.CallText.Store ||
			uint64(span.Offset)+uint64(span.Length) >= uint64(shape.CallText.Offset)+uint64(shape.CallText.Length) {
			continue
		}
		previous, found := parseBeforeShape[key.statement]
		if !found || span.Offset < calls[previous].Offset {
			parseBeforeShape[key.statement] = key
		}
	}
	if len(parseBeforeShape) != 0 && a.config.Engine != "emuera-em" {
		removed := make(map[model.DiagnosticCandidate]bool)
		for statement := range parseBeforeShape {
			ref := invalidShapes[statement]
			if spec, ok := contracts.BuiltinView(a.names.Function(ref.Target)); ok {
				sources := make([]string, len(ref.Arguments))
				for i := range ref.Arguments {
					sources[i] = ref.Arguments[i].Source
				}
				issues, _, _ := contracts.CheckBuiltinMethodShape(ref.At, ref.Target, sources, spec.MethodContractForEngine(a.config.Engine), spec.CountContractsForEngine(a.config.Engine))
				for _, issue := range issues {
					removed[issue] = true
				}
			}
		}
		candidates := a.result.Candidates[:0]
		for _, candidate := range a.result.Candidates {
			if !removed[candidate] {
				candidates = append(candidates, candidate)
			}
		}
		a.result.Candidates = candidates
	}
	if len(a.loadConstructionCandidates) != 0 && len(invalidShapes) != 0 {
		removed := make(map[model.DiagnosticCandidate]bool)
		for statement, ref := range invalidShapes {
			if !printStatements[statement] {
				continue
			}
			_, legacyFirst := parseBeforeShape[statement]
			for _, candidate := range a.loadConstructionCandidates[ref.At] {
				if a.config.Engine == "emuera-1824" && legacyFirst && strings.Contains(candidate.Message, `"GETBIT"`) {
					continue
				}
				removed[candidate] = true
			}
		}
		candidates := a.result.Candidates[:0]
		for _, candidate := range a.result.Candidates {
			if !removed[candidate] {
				candidates = append(candidates, candidate)
			}
		}
		a.result.Candidates = candidates
	}
	if a.config.Engine == "common" {
		for key := range parseFirst {
			first, exists := failed[key.statement]
			if exists && printStatements[key.statement] && first.site != key.site &&
				!parseFirst[constructionCallSite{key.statement, first.site}] {
				ambiguous[key.statement] = true
			}
		}
	}
	if len(failed) == 0 && len(parseFailed) == 0 {
		return
	}
	checks := a.result.RuntimeChecks[:0]
	for _, check := range a.result.RuntimeChecks {
		if parseFailed[check.Statement] {
			first, legacyFirst := legacyParseFirst[check.Statement]
			if a.config.Engine != "emuera-1824" || !legacyFirst || first != (constructionCallSite{check.Statement, check.Site}) {
				continue
			}
		}
		if ambiguous[check.Statement] {
			continue
		}
		if _, invalid := invalidShapes[check.Statement]; invalid && printStatements[check.Statement] {
			first, legacyFirst := parseBeforeShape[check.Statement]
			if a.config.Engine != "emuera-1824" || !legacyFirst || first != (constructionCallSite{check.Statement, check.Site}) {
				continue
			}
		}
		if first, exists := failed[check.Statement]; exists {
			key := constructionCallSite{check.Statement, check.Site}
			call := calls[key]
			rule, known := contracts.Rule(check.Candidate.Code)
			if known && rule.Severity != contracts.Error && check.OnConstruction && !within[key] &&
				call.Length > 0 && call.Store == first.span.Store &&
				(containedCallSpan(first.span, call) || uint64(call.Offset)+uint64(call.Length) <= uint64(first.span.Offset)) {
				checks = append(checks, check)
				continue
			}
			if first.site != 0 {
				if check.Site != first.site {
					continue
				}
				checks = append(checks, check)
				continue
			}
			if !check.OnConstruction {
				continue
			}
			if within[key] {
				continue
			}
			if first.span.Length > 0 && call.Length > 0 && call.Store == first.span.Store &&
				(call == first.span || uint64(call.Offset) >= uint64(first.span.Offset)+uint64(first.span.Length)) {
				continue
			}
		}
		checks = append(checks, check)
	}
	for statement, failed := range parseFailed {
		if failed {
			checks = append(checks, model.RuntimeDiagnostic{Statement: statement, Suppressed: true, ParseFailed: true})
		}
	}
	a.result.RuntimeChecks = checks
}

func callConstructionCommand(command string) bool {
	if model.IsStaticCall(command) {
		return true
	}
	switch command {
	case "CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	}
	return false
}

type constructionCallSite struct {
	statement model.StatementID
	site      uint32
}

func (a *projectAnalyzer) constructionCallsAfterDivision(project model.Project, failed map[model.StatementID]model.TextRef) map[constructionCallSite]bool {
	blocked := make(map[constructionCallSite]bool)
	policy, known := semanticCallSyntaxPolicy(a.loader.Runtime)
	if !known {
		return blocked
	}
	byStatement := make(map[model.StatementID][]int)
	for i, ref := range a.result.Expressions {
		if _, ok := failed[ref.Statement]; ok && ref.Site != 0 {
			byStatement[ref.Statement] = append(byStatement[ref.Statement], i)
		}
	}
	for _, source := range project.SourceView() {
		for _, line := range source.Lines {
			operand := failed[line.Statement]
			if operand.Length == 0 {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			detail, ok := source.IR.StatementDetail(record.Detail)
			if !ok {
				continue
			}
			refs := a.expressionReferencesInOperand(byStatement[line.Statement], operand)
			if len(refs) == 0 {
				continue
			}
			store := model.NewExprStore()
			id, parsed := model.ParseExecutionExpressionWithPolicy(&store, source.IR.Text(operand), policy)
			if !parsed {
				continue
			}
			var execution []semanticCallExecution
			visitConstructionCalls(&store, id, false, false, &execution)
			if !a.matchSemanticCallExecution(source, detail.Calls, operand, refs, execution) {
				continue
			}
			for i, ref := range refs {
				if execution[i].excluded {
					r := a.result.Expressions[ref]
					blocked[constructionCallSite{r.Statement, r.Site}] = true
				}
			}
		}
	}
	return blocked
}

func visitConstructionCalls(store *model.ExprStore, id model.ExprID, blocked, inCall bool, out *[]semanticCallExecution) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprCall:
		*out = append(*out, semanticCallExecution{name: store.Symbol(node.Symbol()), excluded: blocked})
		for _, arg := range store.Args(node) {
			visitConstructionCalls(store, arg, blocked, true, out)
		}
	case model.ExprArray:
		for _, arg := range store.Args(node) {
			visitConstructionCalls(store, arg, blocked, true, out)
		}
	case model.ExprUnary:
		return visitConstructionCalls(store, node.Left, blocked, inCall, out)
	case model.ExprBinary:
		left := visitConstructionCalls(store, node.Left, blocked, inCall, out)
		right := visitConstructionCalls(store, node.Right, blocked || left, inCall, out)
		if !inCall && (store.Symbol(node.Symbol()) == "/" || store.Symbol(node.Symbol()) == "%") {
			numerator := expr.EvaluateID(store, node.Left, nil, Key, nil)
			denominator := expr.EvaluateID(store, node.Right, nil, Key, nil)
			if numerator.Known && numerator.Fault == "" && denominator.Known && denominator.Fault == "" && denominator.Value == 0 {
				return true
			}
		}
		return left || right
	case model.ExprConditional:
		condition := visitConstructionCalls(store, node.Left, blocked, inCall, out)
		left := visitConstructionCalls(store, node.Right, blocked || condition, inCall, out)
		right := visitConstructionCalls(store, node.Third, blocked || condition || left, inCall, out)
		return condition || left || right
	}
	return false
}
