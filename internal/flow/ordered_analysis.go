package flow

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

const functionDirective = "#FUNCTIONS"

func (p *projectIR) ParseFile(loaded model.SourceFile) (flowir.Source, bool) {
	return p.CollectFile(loaded), true
}

func (p *projectIR) CollectFile(source model.SourceFile) flowir.Source {
	state := newFileState(p, source)
	file := state.Run()
	p.MergeFileDelta(state.delta)
	return file
}

type fileState struct {
	project *projectIR
	source  model.SourceFile
	delta   fileAnalysisDelta
}

type fileAnalysisDelta struct {
	result flowproof.WorkResult
}

func newFileState(project *projectIR, source model.SourceFile) *fileState {
	return &fileState{
		project: project, source: source,
		delta: fileAnalysisDelta{
			result: flowproof.WorkResult{Result: flowreport.Result{}, Proofs: project.result.Proofs, Metrics: &project.metrics, Audit: project.result.Audit, SummaryRuntimeProof: project.result.SummaryRuntimeProof, LoadTimeReduction: project.result.LoadTimeReduction},
		},
	}
}

func (p *projectIR) MergeFileDelta(delta fileAnalysisDelta) {
	p.result.RuntimeChecks = append(p.result.RuntimeChecks, delta.result.RuntimeChecks...)
	p.result.DeferredForRanges = append(p.result.DeferredForRanges, delta.result.DeferredForRanges...)
	p.result.Diagnostics = append(p.result.Diagnostics, delta.result.Diagnostics...)
	p.result.Errors += delta.result.Errors
	p.result.Warnings += delta.result.Warnings
	p.result.Infos += delta.result.Infos
}

func (s *fileState) Result() *flowproof.WorkResult {
	return &s.delta.result
}

func (c *scopeView) FunctionsFor(...string) map[string]flowir.Function {
	return c.project.functions
}

func (c *scopeView) Globals() map[string]flowir.GlobalDecl {
	return c.project.globalDecls
}

type orderedAnalysis struct {
	source               model.SourceFile
	result               *flowproof.WorkResult
	scope                scopeView
	flowChecks           flowChecker
	structure            structureAnalyzer
	cur                  *flowir.Function
	publishCur           bool
	headerOpen           bool
	stack                []flowcfg.Block
	decls                map[string]flowir.Location
	constValues          map[string]int
	constantBase         map[string]int
	locals               map[string]flowir.LocalDecl
	dead                 bool
	conditionalNext      bool
	sifAt                *flowir.Location
	sifFalseAt           *flowir.Location
	sifLiteralFalse      bool
	sifConfigFalse       bool
	configConstants      flowcertificate.ConfigConstantScope
	cfgLines             []model.FlowLine
	loopRanges           []map[string]flowir.ValueRange
	loopProofs           []*flowproof.ForRangeProof
	forSource            *flowcertificate.ForSourceView
	rangeEvidence        map[string]proofsource.ArrayDeclarationWitness
	constEvidence        map[string]proofsource.ConstDeclarationEvidence
	constEvidenceInvalid map[string]bool
	pendingSIFRange      *flowir.RangeRefinement
	semanticScratch      flowcfg.Frame
	uncertainFunctions   map[model.StatementID]bool
	structureUncertain   bool
}

func newOrderedAnalysis(state *fileState) *orderedAnalysis {
	p := state.project
	constants := p.constantBase
	if constants == nil {
		constants = flowproof.GlobalConstValues(p.globalDecls)
	}
	context := stageContext{project: state.project, source: &state.source, result: state.Result()}
	return &orderedAnalysis{
		source:               state.source,
		result:               state.Result(),
		scope:                scopeView{stageContext: context},
		flowChecks:           flowChecker{stageContext: context},
		structure:            structureAnalyzer{stageContext: context},
		decls:                map[string]flowir.Location{},
		constValues:          flowproof.CopyConstantScope(nil, constants),
		constantBase:         constants,
		configConstants:      flowcertificate.NewConfigConstantScope(p.globalConfig),
		locals:               map[string]flowir.LocalDecl{},
		rangeEvidence:        map[string]proofsource.ArrayDeclarationWitness{},
		constEvidence:        map[string]proofsource.ConstDeclarationEvidence{},
		constEvidenceInvalid: map[string]bool{},
		forSource:            &flowcertificate.ForSourceView{File: state.source, FilePolicy: p.namePolicy, Context: p.VerificationContext()},
		uncertainFunctions:   uncertainStructureFunctions(state.source),
	}
}

func uncertainStructureFunctions(source model.SourceFile) map[model.StatementID]bool {
	uncertain := map[model.StatementID]bool{}
	function := 0
	for _, line := range source.Lines {
		for function < len(source.Functions) && line.Statement >= source.Functions[function].Statements.End {
			function++
		}
		if function == len(source.Functions) || line.Statement < source.Functions[function].Statements.Start {
			continue
		}
		record := source.IR.StatementRef(line.Statement)
		if line.DeclarationFree && line.ConditionalDepth == 0 && !source.SourceSetAmbiguous && record != nil && source.IR.Symbol(record.Command) == "PRINTL" && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) == 0 {
			continue
		}
		if line.Analyze && (line.ConditionalDepth != 0 || line.Ambiguous || record != nil && record.Flags&(model.StatementUncertainOperands|model.StatementSyntaxInvalid) != 0) {
			uncertain[source.Functions[function].Header] = true
		}
	}
	return uncertain
}

func (s *fileState) Run() flowir.Source {
	analysis := newOrderedAnalysis(s)
	defer func() { analysis.forSource.Compiled = nil; analysis.forSource.Attempted = false }()
	if s.project.sourceView == nil {
		s.project.sourceView = flowir.NewModelStatementView(
			s.source.IR, []model.SourceFile{s.source},
		)
		s.project.sourceView.Engine = s.project.options.Engine
	}
	for _, line := range s.source.Lines {
		at := flowir.Location{File: s.source.Path, Line: int(line.Line), Column: 1}
		statement := flowir.SyntaxStatement{}
		if line.Statement != 0 {
			statement = flowir.StatementFromModel(s.source.StatementAt(line.Statement))
		}
		var ir flowir.Statement
		if line.Analyze {
			ir = flowir.Statement{Model: s.project.sourceView, ID: uint32(line.Statement)}
		}
		analysis.AnalyzeLine(preprocessedSourceLine{
			ParsedSourceLine: flowir.ParsedSourceLine{At: at, EndLine: int(line.EndLine), ID: line.Statement, St: statement},
			ir:               ir, cfgCommand: line.CFGCommand, conditionalDepth: int(line.ConditionalDepth),
			sifBreak: line.SIFBreak, analyze: line.Analyze,
		})
	}
	return analysis.Finish()
}

func (a *orderedAnalysis) AnalyzeLine(src preprocessedSourceLine) {
	a.semanticScratch.Reset()
	scope := a.scope
	flowChecks, structure := a.flowChecks, a.structure
	st, stop := structure.BeginLine(a, src)
	if stop {
		return
	}
	if st.Kind != model.StatementDirective {
		a.headerOpen = false
	}
	sourceCmd, cmd := structure.Command(st)
	if src.cfgCommand == model.CFGGuardAnchor || src.conditionalDepth > 0 || src.ir.UncertainOperands() {
		return
	}
	if !a.structureUncertain {
		a.MarkCaseBody(st, cmd)
		cmd, stop = structure.ConsumeStatement(a, src, cmd, sourceCmd)
		if stop {
			return
		}
	}
	a.CaptureRangeDeclaration(src)
	if scope.ConsumeBinding(a, src, cmd) {
		return
	}
	flowChecks.CheckSource(a, src)
	if !a.structureUncertain {
		structure.FinishStatement(a, src, cmd)
	}
}

func (a *orderedAnalysis) MarkCaseBody(st flowir.SyntaxStatement, cmd string) {
	if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "SELECTCASE" {
		return
	}
	top := &a.stack[len(a.stack)-1]
	if !top.CaseBodyOpen || cmd == "CASE" || cmd == "CASEELSE" {
		return
	}
	if st.Kind == model.StatementLabel || st.Kind == model.StatementFunction {
		top.CaseBodyExecutable = true
		return
	}
	if st.Kind == model.StatementCommand && caseBodyCommandExecutable(cmd) {
		top.CaseBodyExecutable = true
	}
}

func caseBodyCommandExecutable(cmd string) bool {
	if cmd == "" || flowproof.IsDirective(cmd) {
		return false
	}
	switch cmd {
	case "ENDIF", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST", "ENDCATCH", "ENDFUNC":
		return false
	default:
		return true
	}
}

func (s structureAnalyzer) Command(st flowir.SyntaxStatement) (string, string) {
	sourceCmd, cmd := st.Command, st.Command
	if strings.HasPrefix(st.Text, "[") && strings.HasSuffix(st.Text, "]") {
		switch cmd {
		case "ENDIF":
			cmd = "PPENDIF"
		case "ELSE", "ELSEIF":
			cmd = "PPELSE"
		default:
			if strings.HasPrefix(cmd, "IF") {
				cmd = "PPIF"
			} else if strings.HasPrefix(cmd, "ELSEIF_") {
				cmd = "PPELSEIF"
			}
		}
	}
	if runtimelex.PrintDataCommand(cmd) || cmd == "STRDATA" {
		cmd = "DATA"
	} else if cmd == "DATA" && strings.TrimSpace(st.Text) != "DATA" {
		cmd = ""
	}
	return sourceCmd, cmd
}

func (s structureAnalyzer) FinishStatement(a *orderedAnalysis, src preprocessedSourceLine, cmd string) {
	st, at := src.St, src.At
	if cmd == "FOR" {
		if name, bounds, ok := flowproof.ForValueRange(src.ir.CachedOperands(), a.constValues); ok {
			a.loopRanges = append(a.loopRanges, map[string]flowir.ValueRange{flowir.StateName(a.scope.project.namePolicy, pkpolicy.NameVariables, name): bounds})
		} else {
			a.loopRanges = append(a.loopRanges, nil)
		}
		proof := flowproof.NewForRangeProof(src.ir, a.constValues, a.forSource, a.scope.project.namePolicy)
		if proof != nil && a.locals[proof.Name].Ref {
			proof = nil
		}
		a.loopProofs = append(a.loopProofs, proof)
	}
	if cmd == "NEXT" && len(a.loopRanges) > 0 {
		if len(a.loopProofs) > 0 {
			a.loopProofs[len(a.loopProofs)-1].Flush(a.result)
			a.loopProofs = a.loopProofs[:len(a.loopProofs)-1]
		}
		a.loopRanges = a.loopRanges[:len(a.loopRanges)-1]
	}
	switch cmd {
	case "ENDIF", "PPENDIF", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST", "CATCH", "ENDCATCH":
		a.dead = false
	case "RETURN", "THROW", "QUIT", "FORCE_QUIT", "BEGIN", "FORCE_BEGIN", "JUMP", "GOTO":
		a.dead = !a.conditionalNext && flowproof.UnconditionalTransfer(a.stack)
	}
	if cmd != "SIF" {
		a.conditionalNext = false
		return
	}
	if refinement, ok := sifContinueRefinement(src.ir.CachedExpression(), a.constValues, a.scope.project.namePolicy); ok {
		a.pendingSIFRange = &refinement
	}
	a.conditionalNext = true
	sif := at
	a.sifAt = &sif
	if orderedCondition(src, a.constValues) == 0 {
		a.sifFalseAt = &sif
		value, literal := flowproof.LiteralOperandCondition(src.ir.CachedExpression(), st.Operands)
		a.sifLiteralFalse = literal && value == 0
		value, _, config := flowproof.ConfigConditionEvidence(src.ir.CachedExpression(), st.Operands, a.configConstants, a.scope.project.namePolicy)
		a.sifConfigFalse = config && value == 0
	}
}

func (a *orderedAnalysis) CaptureRangeDeclaration(src preprocessedSourceLine) {
	declaration := src.ir.CachedDeclaration()
	if declaration.Recognized && !a.scope.project.declarationValidity[src.ID] {
		return
	}
	a.CaptureConstDeclaration(src, declaration)
	if name := flowir.StateName(a.scope.project.namePolicy, pkpolicy.NameVariables, declaration.Name); name != "" {
		if _, duplicate := a.decls[name]; duplicate {
			a.rangeEvidence[name] = proofsource.ArrayDeclarationWitness{}
			return
		}
	}
	name, dims, _, ok := flowproof.DimDecl(declaration, a.constValues)
	if !ok {
		return
	}
	if evidence, ok := flowproof.RangeDeclarationEvidence(src.At, src.St.Text, name, dims, declaration, a.RangeConstantEvidence); ok {
		a.rangeEvidence[flowir.StateName(a.scope.project.namePolicy, pkpolicy.NameVariables, name)] = evidence
	}
}

func (a *orderedAnalysis) RangeConstantEvidence(name string) (proofsource.ConstDeclarationEvidence, bool) {
	if evidence, ok := a.constEvidence[name]; ok {
		return evidence, true
	}
	if _, local := a.decls[name]; local || a.constEvidenceInvalid[name] {
		return proofsource.ConstDeclarationEvidence{}, false
	}
	return flowproof.GlobalRangeConstantEvidence(a.scope.Globals(), name, a.scope.project.namePolicy)
}

func (a *orderedAnalysis) CaptureConstDeclaration(src preprocessedSourceLine, declaration model.DeclarationSyntax) {
	if declaration.Name == "" {
		return
	}
	name := flowir.StateName(a.scope.project.namePolicy, pkpolicy.NameVariables, declaration.Name)
	if _, duplicate := a.decls[name]; duplicate {
		delete(a.constEvidence, name)
		a.constEvidenceInvalid[name] = true
		return
	}
	invalidate := func() {
		if _, exists := a.constEvidence[name]; exists {
			delete(a.constEvidence, name)
			a.constEvidenceInvalid[name] = true
		}
	}
	if !declaration.Has(model.DeclarationConst) || flowproof.InitializerValueCount(declaration) != 1 {
		invalidate()
		return
	}
	value, ok := flowir.EvalConstExpr(strings.TrimSpace(declaration.Initializer(0)), a.constValues)
	if !ok {
		invalidate()
		return
	}
	digest := sha256.Sum256([]byte(src.St.Text))
	if a.constEvidenceInvalid[name] {
		return
	}
	if _, duplicate := a.constEvidence[name]; duplicate {
		delete(a.constEvidence, name)
		a.constEvidenceInvalid[name] = true
		return
	}
	a.constEvidence[name] = proofsource.ConstDeclarationEvidence{
		Identity: fmt.Sprintf("%s:%d", src.At.File, src.At.Line), Source: src.St.Text,
		SHA256: hex.EncodeToString(digest[:]), Name: declaration.Name, Value: value,
	}
}

func (c flowChecker) CheckSource(a *orderedAnalysis, src preprocessedSourceLine) {
	if c.project.parseFailures[model.StatementID(src.ir.Index())] {
		return
	}
	loadTimeConstruction := contracts.ExecutionFor(src.St.Command).LoadTimeConstruction(c.project.runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES"))
	if a.structureUncertain || a.dead && !loadTimeConstruction {
		return
	}
	p := c.project
	r := c.result
	at := src.At
	varSizes, aliases := p.variableSizes, p.aliases
	globalDecls := a.scope.Globals()
	hasIndexes := false
	typed := src.ir.EachCachedIndexUse(func(string, *flowir.Arena, []ExprID, bool) bool {
		hasIndexes = true
		return false
	})
	if typed && hasIndexes {
		var ranges map[string]flowir.ValueRange
		if len(a.loopRanges) > 0 && flowproof.RangeIndexExecutionCertain(a.stack, at) {
			ranges = flowproof.ActiveRanges(a.loopRanges)
		}
		declaredDims, rangeDims := flowproof.TypedIndexedDimensionSets(src.ir, varSizes, a.locals, globalDecls, len(ranges) > 0, a.scope.project.functionLocalDimensions, a.scope.project.namePolicy)
		if loadTimeConstruction && a.dead {
			flowproof.CheckTypedConstructedDeclaredIndexes(r, src.ir, at, declaredDims, a.constValues, a.scope.project.namePolicy)
			return
		}
		flowproof.CheckTypedVariableIndexes(r, src.ir, at, varSizes, a.locals, a.constValues, a.scope.project.namePolicy)
		if len(ranges) > 0 {
			flowproof.CheckTypedRangeIndexes(r, src.ir, at, rangeDims, a.locals, ranges, a.constValues, flowproof.TypedRangeProofContext{
				Proofs: a.loopProofs, Evidence: a.rangeEvidence, Globals: globalDecls, NamePolicy: a.scope.project.namePolicy,
			})
		}
		flowproof.CheckTypedAliasIndexes(r, src.ir, at, varSizes, aliases, a.scope.project.namePolicy)
		flowproof.CheckTypedDeclaredIndexes(r, src.ir, at, declaredDims, a.constValues, a.scope.project.namePolicy)
	}
}

func (s structureAnalyzer) BeginLine(a *orderedAnalysis, src preprocessedSourceLine) (flowir.SyntaxStatement, bool) {
	source := *s.source
	if src.sifBreak {
		a.ClearSIF()
		return flowir.SyntaxStatement{}, true
	}
	st := src.St
	directive := st.Command
	if !src.analyze {
		return flowir.SyntaxStatement{}, true
	}
	a.ConsumeSIF(st, src.At)
	if record, ok := source.IR.Statement(src.ID); ok && record.Flags&model.StatementFlowInvalid != 0 {
		return flowir.SyntaxStatement{}, true
	}
	if s.IgnoreERBDirective(a, directive) {
		return flowir.SyntaxStatement{}, true
	}
	a.cfgLines = append(a.cfgLines, model.NewFlowLine(src.ID, src.cfgCommand))
	a.ConsumePendingSIFRange(st)
	if s.ConsumeBoundary(a, src) {
		return flowir.SyntaxStatement{}, true
	}
	return st, false
}

func (a *orderedAnalysis) ClearSIF() {
	if a.sifAt != nil {
		a.sifAt, a.sifFalseAt, a.sifLiteralFalse, a.sifConfigFalse = nil, nil, false, false
	}
}

func (a *orderedAnalysis) ConsumeSIF(st flowir.SyntaxStatement, at flowir.Location) {
	if a.sifAt == nil {
		return
	}
	if flowproof.IsSIFStatement(st, st.Command) && a.sifFalseAt != nil && !a.sifLiteralFalse && !a.sifConfigFalse {
		flowproof.Add(a.result, at, flowreport.Warn, "ERA153", "statement is unreachable because previous SIF condition is 0")
	}
	a.sifAt, a.sifFalseAt, a.sifLiteralFalse, a.sifConfigFalse = nil, nil, false, false
}

func (s structureAnalyzer) IgnoreERBDirective(a *orderedAnalysis, directive string) bool {
	if !strings.EqualFold(filepath.Ext(s.source.Path), ".erb") || !strings.HasPrefix(directive, "#") || a.cur != nil && a.headerOpen {
		return false
	}
	return a.cur != nil || directive != "#FUNCTION" && directive != functionDirective
}

func (a *orderedAnalysis) ConsumePendingSIFRange(st flowir.SyntaxStatement) {
	if a.pendingSIFRange == nil {
		return
	}
	if st.Kind == model.StatementCommand && st.Command == "CONTINUE" {
		refineLoopRange(a.loopRanges, *a.pendingSIFRange)
	}
	a.pendingSIFRange = nil
}

func (c scopeView) ConsumeBinding(a *orderedAnalysis, src preprocessedSourceLine, cmd string) bool {
	declaration := src.ir.CachedDeclaration()
	if c.BindingValid(src, cmd, declaration) {
		if c.ApplyBinding(a, src, cmd) {
			return true
		}
	}
	setExpressionFunction(a, cmd)
	return false
}

func (c scopeView) BindingValid(src preprocessedSourceLine, cmd string, declaration model.DeclarationSyntax) bool {
	valid := !declaration.Recognized || c.project.declarationValidity[src.ID]
	return valid && (!strings.EqualFold(filepath.Ext(c.source.Path), ".erh") || !strings.HasPrefix(cmd, "#DIM") || !flowproof.DimHasOption(declaration, model.DeclarationRef))
}

func (c scopeView) ApplyBinding(a *orderedAnalysis, src preprocessedSourceLine, cmd string) bool {
	binding, ok := c.project.declarationBindings[src.ID]
	if !ok || a.cur == nil || bindingEventLocalSize(a.cur, cmd, c.project.namePolicy, c.project.options.Engine) {
		return false
	}
	name := flowir.StateName(a.scope.project.namePolicy, pkpolicy.NameVariables, binding.Name)
	if name == "" {
		if binding.Private && a.cur != nil {
			for _, parameter := range a.cur.ParamNames {
				if parameter == binding.Name {
					applyParameterBinding(a.cur, binding.Name, binding)
					break
				}
			}
		}
		return false
	}
	if _, duplicate := a.decls[name]; duplicate && cmd != "#LOCALSIZE" && cmd != "#LOCALSSIZE" {
		return true
	}
	a.decls[name] = src.At
	delete(a.constValues, name)
	a.configConstants.Shadow(name)
	if binding.ConstKnown {
		a.constValues[name] = binding.ConstValue
	}
	if evidence, valid := flowcertificate.BindingConfigConstant(binding, a.scope.project.namePolicy); valid {
		a.configConstants.Set(name, evidence)
	}
	a.locals[name] = flowir.LocalDecl{Dims: flowir.CloneInts(binding.Dimensions), String: binding.String, Character: binding.Character, Ref: binding.Ref, Constant: binding.Constant, UnknownArray: binding.UnknownArray}
	applyParameterBinding(a.cur, name, binding)
	return false
}

func bindingEventLocalSize(f *flowir.Function, cmd string, policy pkpolicy.NamePolicy, engine string) bool {
	return flowir.EventFunctionForRuntime(policy, engine, f.Name) && (cmd == "#LOCALSIZE" || cmd == "#LOCALSSIZE")
}

func applyParameterBinding(f *flowir.Function, name string, binding model.VariableSymbol) {
	for i, parameter := range f.ParamNames {
		if parameter != name {
			continue
		}
		f.ParamStrings[i], f.ParamTypeKnown[i] = binding.String, true
		if i < len(f.ParamBindingUnknown) {
			f.ParamBindingUnknown[i] = false
		}
		f.ParamRefs[i], f.ParamPrivate[i] = binding.Ref, true
		f.ParamConst[i] = binding.Constant
		f.ParamDims[i] = flowir.CloneInts(binding.Dimensions)
		f.ParamOptional[i] = !binding.Ref
	}
}

func setExpressionFunction(a *orderedAnalysis, cmd string) {
	if (cmd != "#FUNCTION" && cmd != functionDirective) || a.cur == nil || flowir.SystemFunctionForRuntime(a.scope.project.namePolicy, a.scope.project.options.Engine, a.cur.Name) || flowir.StartsWithDigit(a.cur.Name) || a.cur.Expression {
		return
	}
	a.cur.Expression = true
	a.cur.StringReturn = cmd == functionDirective
}

func (s structureAnalyzer) ConsumeStatement(a *orderedAnalysis, src preprocessedSourceLine, cmd, sourceCmd string) (string, bool) {
	if s.BeforeFirstCase(a, src, cmd) {
		return cmd, true
	}
	s.CheckExpressionCommand(a, src.St, src.At, sourceCmd)
	s.CheckTryListCommand(a, src.At, cmd)
	dataInvalid := s.CheckDataCommand(a, src.St, src.At, sourceCmd)
	if dataInvalid {
		cmd = ""
	}
	s.HandleStatement(a, src, cmd, sourceCmd)
	s.CheckLoopControl(a, src.At, cmd)
	return cmd, false
}

func (s structureAnalyzer) BeforeFirstCase(a *orderedAnalysis, src preprocessedSourceLine, cmd string) bool {
	if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "SELECTCASE" || a.stack[len(a.stack)-1].SeenCase ||
		src.St.Kind != model.StatementCommand || cmd == "CASE" || cmd == "CASEELSE" || cmd == "ENDSELECT" {
		return false
	}
	flowproof.Add(s.result, src.At, flowreport.Error, "ERA052", cmd+" appears before the first CASE in SELECTCASE")
	a.cfgLines[len(a.cfgLines)-1] = a.cfgLines[len(a.cfgLines)-1].WithEmpty()
	return true
}

func (s structureAnalyzer) CheckExpressionCommand(a *orderedAnalysis, st flowir.SyntaxStatement, at flowir.Location, sourceCmd string) {
	if a.cur != nil && a.cur.Expression && methodUnsafeCommand(sourceCmd) && !flowir.AssignmentStatement(st) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA051", sourceCmd+" is not valid inside an expression function")
	}
}

func (s structureAnalyzer) CheckTryListCommand(a *orderedAnalysis, at flowir.Location, cmd string) {
	if len(a.stack) > 0 && flowproof.IsTryList(a.stack[len(a.stack)-1].Kind) && cmd != "FUNC" && cmd != "ENDFUNC" && !flowproof.IsDirective(cmd) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA038", cmd+" is not allowed inside "+a.stack[len(a.stack)-1].Kind)
	}
}

func (s structureAnalyzer) CheckDataCommand(a *orderedAnalysis, st flowir.SyntaxStatement, at flowir.Location, sourceCmd string) bool {
	invalid := s.InvalidDataContent(a, st, at, sourceCmd)
	s.CheckDataPlacement(a, at, sourceCmd, &invalid)
	if !invalid && isDataEntry(sourceCmd) && len(a.stack) > 0 {
		a.stack[len(a.stack)-1].DataCount++
	}
	return invalid
}

func (s structureAnalyzer) InvalidDataContent(a *orderedAnalysis, st flowir.SyntaxStatement, at flowir.Location, sourceCmd string) bool {
	if len(a.stack) == 0 || st.Kind != model.StatementCommand {
		return false
	}
	top := a.stack[len(a.stack)-1].Kind
	if (top != "DATA" && top != "DATALIST") || dataCommandAllowed(top, sourceCmd) || flowproof.IsDirective(sourceCmd) {
		return false
	}
	flowproof.Add(s.result, at, flowreport.Error, "ERA171", sourceCmd+" is not allowed inside "+top+" block")
	return true
}

func dataCommandAllowed(top, sourceCmd string) bool {
	if top == "DATA" {
		return sourceCmd == "DATA" || sourceCmd == "DATAFORM" || sourceCmd == "DATALIST" || sourceCmd == "ENDDATA"
	}
	return sourceCmd == "DATA" || sourceCmd == "DATAFORM" || sourceCmd == "ENDLIST"
}

func (s structureAnalyzer) CheckDataPlacement(a *orderedAnalysis, at flowir.Location, sourceCmd string, invalid *bool) {
	if isDataEntry(sourceCmd) && !inDataBlock(a.stack) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA171", sourceCmd+" outside a PRINTDATA or STRDATA block")
	}
	if sourceCmd == "DATALIST" && !inData(a.stack) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA171", "DATALIST outside a PRINTDATA or STRDATA block")
		*invalid = true
	}
}

func isDataEntry(cmd string) bool {
	return cmd == "DATA" || cmd == "DATAFORM"
}

func inDataBlock(stack []flowcfg.Block) bool {
	return len(stack) > 0 && (stack[len(stack)-1].Kind == "DATA" || stack[len(stack)-1].Kind == "DATALIST")
}

func inData(stack []flowcfg.Block) bool {
	return len(stack) > 0 && stack[len(stack)-1].Kind == "DATA"
}

func (s structureAnalyzer) HandleStatement(a *orderedAnalysis, src preprocessedSourceLine, cmd, sourceCmd string) {
	switch cmd {
	case "IF", "SELECTCASE", "FOR", "REPEAT", "WHILE", "DO", "DATA", "DATALIST":
		s.OpenBlock(a, src, cmd, sourceCmd)
	case "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM":
		a.stack = append(a.stack, flowcfg.Block{Kind: "CATCH", At: src.At})
	case "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		s.OpenTryList(a, src.At, cmd)
	case "FUNC", "ENDFUNC":
		s.HandleTryListFunction(a, src, cmd)
	case "NOSKIP", "ENDNOSKIP":
		s.HandleNoSkip(a, src.At, cmd)
	case "ELSE", "ELSEIF":
		s.HandleElse(a, src.At, cmd)
	case "CASE", "CASEELSE":
		s.HandleCase(a, src, cmd)
	case "ENDIF", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST":
		s.CloseStatementBlock(a, src.At, cmd)
	case "CATCH", "ENDCATCH":
		s.HandleCatch(a, src.At, cmd)
	}
}

func (s structureAnalyzer) OpenBlock(a *orderedAnalysis, src preprocessedSourceLine, cmd, sourceCmd string) {
	if cmd == "DATA" && isDataEntry(sourceCmd) {
		return
	}
	constant := orderedCondition(src, a.constValues)
	stringValue, valueTypeKnown := false, false
	if cmd == "SELECTCASE" {
		stringValue, valueTypeKnown = flowproof.StaticValueType(src.St.Operands, a.locals, a.scope.Globals(), a.scope.FunctionsFor(src.St.Operands), floweval.ExpressionStringTypeContext{Engine: s.project.options.Engine, Policy: s.project.namePolicy, Custom: s.project.options.Builtins})
	}
	a.stack = append(a.stack, flowcfg.Block{Kind: cmd, At: src.At, Constant: constant, StringValue: stringValue, ValueTypeKnown: valueTypeKnown})
	if cmd == "IF" && constant == 0 {
		a.dead = true
	}
}

func (s structureAnalyzer) OpenTryList(a *orderedAnalysis, at flowir.Location, cmd string) {
	if len(a.stack) > 0 && flowproof.IsTryList(a.stack[len(a.stack)-1].Kind) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA038", "nested "+cmd+" block")
	}
	a.stack = append(a.stack, flowcfg.Block{Kind: cmd, At: at})
}

func (s structureAnalyzer) HandleTryListFunction(a *orderedAnalysis, src preprocessedSourceLine, cmd string) {
	if len(a.stack) == 0 || !flowproof.IsTryList(a.stack[len(a.stack)-1].Kind) {
		flowproof.Add(s.result, src.At, flowreport.Error, "ERA038", cmd+" outside a TRY*LIST block")
		return
	}
	if cmd == "ENDFUNC" {
		a.stack = a.stack[:len(a.stack)-1]
		return
	}
	if strings.TrimSpace(src.St.Operands) == "" {
		flowproof.Add(s.result, src.At, flowreport.Error, "ERA156", "FUNC requires a target")
		return
	}
	if a.stack[len(a.stack)-1].Kind == "TRYGOTOLIST" {
		s.CheckTryGotoListTarget(src)
	}
}

func (s structureAnalyzer) CheckTryGotoListTarget(src preprocessedSourceLine) {
	target, _, _, ok := src.ir.CachedFormTarget()
	if ok && (target.HasArguments || target.HasSubname) {
		flowproof.Add(s.result, src.At, flowreport.Error, "ERA046", "TRYGOTOLIST FUNC target cannot have subnames or arguments")
	}
}

func (s structureAnalyzer) HandleNoSkip(a *orderedAnalysis, at flowir.Location, cmd string) {
	if cmd == "ENDNOSKIP" {
		if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "NOSKIP" {
			flowproof.Add(s.result, at, flowreport.Error, "ERA045", "ENDNOSKIP without matching NOSKIP")
			return
		}
		a.stack = a.stack[:len(a.stack)-1]
		return
	}
	if hasNoSkip(a.stack) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA045", "NOSKIP blocks cannot be nested")
		return
	}
	a.stack = append(a.stack, flowcfg.Block{Kind: "NOSKIP", At: at})
}

func hasNoSkip(stack []flowcfg.Block) bool {
	for _, b := range stack {
		if b.Kind == "NOSKIP" {
			return true
		}
	}
	return false
}

func (s structureAnalyzer) HandleElse(a *orderedAnalysis, at flowir.Location, cmd string) {
	if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "IF" {
		flowproof.Add(s.result, at, flowreport.Error, "ERA020", cmd+" without IF")
		return
	}
	if a.stack[len(a.stack)-1].SeenElse {
		flowproof.Add(s.result, at, flowreport.Error, "ERA021", cmd+" after ELSE")
		return
	}
	if cmd != "ELSE" {
		a.dead = false
		return
	}
	a.stack[len(a.stack)-1].SeenElse = true
	constant := a.stack[len(a.stack)-1].Constant
	a.dead = constant != -1 && constant != 0
}

func (s structureAnalyzer) HandleCase(a *orderedAnalysis, src preprocessedSourceLine, cmd string) {
	if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "SELECTCASE" {
		flowproof.Add(s.result, src.At, flowreport.Error, "ERA024", cmd+" without SELECTCASE")
	} else if a.stack[len(a.stack)-1].SeenCaseElse {
		flowproof.Add(s.result, src.At, flowreport.Error, "ERA025", cmd+" after CASEELSE")
	} else if cmd == "CASEELSE" {
		top := &a.stack[len(a.stack)-1]
		s.FinishCaseBody(top)
		top.SeenCase = true
		top.SeenCaseElse = true
		top.CaseBodyOpen = true
		top.CaseBodyExecutable = false
		top.CaseRangeStart = len(top.CaseRanges)
	} else {
		top := &a.stack[len(a.stack)-1]
		s.FinishCaseBody(top)
		top.CaseBodyOpen = true
		top.CaseBodyExecutable = false
		top.CaseRangeStart = len(top.CaseRanges)
		s.CheckCase(a, src)
	}
	a.dead = false
}

func (s structureAnalyzer) FinishCaseBody(b *flowcfg.Block) {
	if !b.CaseBodyOpen {
		return
	}
	for i := b.CaseRangeStart; i < len(b.CaseRanges); i++ {
		b.CaseRanges[i].BodyExecutable = b.CaseBodyExecutable
	}
}

func (s structureAnalyzer) CheckCase(a *orderedAnalysis, src preprocessedSourceLine) {
	top := &a.stack[len(a.stack)-1]
	top.SeenCase = true
	clauses := src.ir.CachedCaseClauses()
	flowproof.CheckCaseTypes(s.result, *top, clauses, a.locals, a.scope.Globals(), a.scope.FunctionsFor(src.St.Operands), src.At, floweval.ExpressionStringTypeContext{Engine: s.project.options.Engine, Policy: s.project.namePolicy, Custom: s.project.options.Builtins})
	flowproof.CheckCaseLiterals(s.result, top, clauses, src.At)
	if top.Constant == -1 {
		return
	}
	matches, known := flowcfg.CaseClausesMatch(clauses, top.Constant)
	if known && !matches {
		flowproof.Add(s.result, src.At, flowreport.Warn, "ERA152", fmt.Sprintf("CASE cannot match constant SELECTCASE value %d", top.Constant))
	}
}

func (s structureAnalyzer) CloseStatementBlock(a *orderedAnalysis, at flowir.Location, cmd string) {
	switch cmd {
	case "ENDIF":
		flowproof.CloseBlock(s.result, &a.stack, "IF", at)
	case "ENDSELECT":
		flowproof.CloseBlock(s.result, &a.stack, "SELECTCASE", at)
	case "NEXT":
		flowproof.CloseBlock(s.result, &a.stack, "FOR", at)
	case "REND":
		flowproof.CloseBlock(s.result, &a.stack, "REPEAT", at)
	case "WEND":
		flowproof.CloseBlock(s.result, &a.stack, "WHILE", at)
	case "LOOP":
		flowproof.CloseBlock(s.result, &a.stack, "DO", at)
	case "ENDDATA":
		s.CloseDataBlock(a, at)
	case "ENDLIST":
		s.CloseDataList(a, at)
	}
}

func (s structureAnalyzer) CloseDataBlock(a *orderedAnalysis, at flowir.Location) {
	if len(a.stack) > 0 && a.stack[len(a.stack)-1].Kind == "DATA" && a.stack[len(a.stack)-1].DataCount == 0 {
		flowproof.Add(s.result, a.stack[len(a.stack)-1].At, flowreport.Info, "ERA207", "PRINTDATA or STRDATA block has no data")
	}
	flowproof.CloseBlock(s.result, &a.stack, "DATA", at)
}

func (s structureAnalyzer) CloseDataList(a *orderedAnalysis, at flowir.Location) {
	if len(a.stack) > 0 && a.stack[len(a.stack)-1].Kind == "DATALIST" {
		if a.stack[len(a.stack)-1].DataCount == 0 {
			flowproof.Add(s.result, a.stack[len(a.stack)-1].At, flowreport.Info, "ERA207", "DATALIST has no data and produces an empty string")
		}
		if len(a.stack) > 1 && a.stack[len(a.stack)-2].Kind == "DATA" {
			a.stack[len(a.stack)-2].DataCount++
		}
	}
	flowproof.CloseBlock(s.result, &a.stack, "DATALIST", at)
}

func (s structureAnalyzer) HandleCatch(a *orderedAnalysis, at flowir.Location, cmd string) {
	if len(a.stack) == 0 || a.stack[len(a.stack)-1].Kind != "CATCH" {
		if cmd == "CATCH" {
			flowproof.Add(s.result, at, flowreport.Error, "ERA030", "CATCH without TRYCCALL-style command")
		} else {
			flowproof.Add(s.result, at, flowreport.Error, "ERA032", "ENDCATCH without CATCH")
		}
		return
	}
	if cmd == "CATCH" {
		s.MarkCatch(a, at)
		return
	}
	s.CloseCatch(a, at)
}

func (s structureAnalyzer) MarkCatch(a *orderedAnalysis, at flowir.Location) {
	if a.stack[len(a.stack)-1].SeenElse {
		flowproof.Add(s.result, at, flowreport.Error, "ERA031", "duplicate CATCH")
		return
	}
	a.stack[len(a.stack)-1].SeenElse = true
}

func (s structureAnalyzer) CloseCatch(a *orderedAnalysis, at flowir.Location) {
	if !a.stack[len(a.stack)-1].SeenElse {
		flowproof.Add(s.result, at, flowreport.Error, "ERA033", "ENDCATCH without CATCH")
	}
	a.stack = a.stack[:len(a.stack)-1]
}

func (s structureAnalyzer) CheckLoopControl(a *orderedAnalysis, at flowir.Location, cmd string) {
	if (cmd == "BREAK" || cmd == "CONTINUE") && !flowproof.InLoop(a.stack) {
		flowproof.Add(s.result, at, flowreport.Error, "ERA035", cmd+" outside a loop")
	}
}

func (a *orderedAnalysis) Finish() flowir.Source {
	source := a.source
	r := a.result
	if a.cur != nil {
		flowproof.CheckFunctionParamDeclarationsIn(
			r, *a.cur, flowproof.FormalConstantValues(a.constValues, a.locals, a.scope.project.globalDecls, a.scope.project.namePolicy),
			floweval.ExpressionStringTypeContext{Engine: a.scope.project.options.Engine, Policy: a.scope.project.namePolicy, Funcs: a.scope.FunctionsFor(), Custom: a.scope.project.options.Builtins},
			contracts.StringIndexContractWithDeclarationsAndAliases(
				a.scope.project.csvNameTables, a.scope.project.erdNameTables,
				func(name string) (model.ValueDeclaration, bool) {
					return flowproof.FormalStringIndexDeclaration(name, a.locals, a.scope.project.globalDecls, a.scope.project.namePolicy)
				},
				a.scope.project.aliases,
				a.scope.project.options.Engine,
			),
		)
	}
	a.structure.FinishFile(a.stack)
	file := flowir.Source{
		Path: source.Path, Encoding: flowir.SourceEncoding(source.Encoding), NamePolicy: a.scope.project.namePolicy, SyntaxPolicy: a.scope.project.syntaxPolicy,
		Model: a.scope.project.sourceView, Flow: model.NewFlowFile(source, a.cfgLines),
	}
	return file.WithLocalDeclarationIndex()
}

func sifContinueRefinement(condition flowir.OperandIR, constants map[string]int, policy pkpolicy.NamePolicy) (flowir.RangeRefinement, bool) {
	arena, id := condition.Arena, condition.Expression
	if !condition.Parsed || arena == nil || !arena.Contains(id) {
		return flowir.RangeRefinement{}, false
	}
	not := arena.NodeAt(id)
	if not.Kind != model.ExprUnary || arena.SymbolValue(not.Symbol()) != "!" || !arena.Contains(not.Left) {
		return flowir.RangeRefinement{}, false
	}
	call := arena.NodeAt(not.Left)
	if call.Kind != model.ExprCall || !policy.Equal(pkpolicy.NameFunctions, arena.SymbolValue(call.Symbol()), "INRANGE") || call.Count != 3 {
		return flowir.RangeRefinement{}, false
	}
	if name, bound := arena.ConstantCallName(arena.SymbolValue(call.Symbol()), int(call.Count)); !bound || name != "INRANGE" {
		return flowir.RangeRefinement{}, false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	if len(args) != 3 {
		return flowir.RangeRefinement{}, false
	}
	if !arena.Contains(args[0]) || !arena.Contains(args[1]) || !arena.Contains(args[2]) {
		return flowir.RangeRefinement{}, false
	}
	name := arena.NodeAt(args[0])
	if name.Kind != model.ExprName {
		return flowir.RangeRefinement{}, false
	}
	min, minOK := flowir.EvalConstID(arena, args[1], constants)
	max, maxOK := flowir.EvalConstID(arena, args[2], constants)
	if !minOK || !maxOK || min > max {
		return flowir.RangeRefinement{}, false
	}
	variable, variableOK := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(name.Symbol()))
	if !variableOK || variable == "" {
		return flowir.RangeRefinement{}, false
	}
	return flowir.RangeRefinement{Name: variable, Bounds: flowir.ValueRange{Min: min, Max: max}}, true
}

func refineLoopRange(scopes []map[string]flowir.ValueRange, refinement flowir.RangeRefinement) {
	for i := len(scopes) - 1; i >= 0; i-- {
		bounds, ok := scopes[i][refinement.Name]
		if !ok {
			continue
		}
		bounds.Min = max(bounds.Min, refinement.Bounds.Min)
		bounds.Max = min(bounds.Max, refinement.Bounds.Max)
		scopes[i][refinement.Name] = bounds
		return
	}
}

func methodUnsafeCommand(cmd string) bool {
	switch cmd {
	case "CALLF", "CALLFORMF", "TRYCALLF", "TRYCALLFORMF", "CALLSHARP":
		return false
	case "TRYGOTOLIST", "FUNC":
		return true
	}
	if strings.HasPrefix(cmd, "CALL") || strings.HasPrefix(cmd, "JUMP") || strings.HasPrefix(cmd, "TRYCALL") || strings.HasPrefix(cmd, "TRYJUMP") ||
		strings.HasPrefix(cmd, "TRYCCALL") || strings.HasPrefix(cmd, "TRYCJUMP") {
		return true
	}
	if strings.HasPrefix(cmd, "PRINT") && strings.HasSuffix(cmd, "W") {
		return true
	}
	switch cmd {
	case "WAIT", "INPUT", "INPUTS", "TINPUT", "TINPUTS", "TONEINPUT", "TONEINPUTS", "TWAIT", "WAITANYKEY", "FORCEWAIT", "ONEINPUT", "ONEINPUTS",
		"BEGIN", "FORCE_BEGIN", "SAVEGAME", "LOADGAME", "LOADDATA", "QUIT", "QUIT_AND_RESTART", "FORCE_QUIT", "FORCE_QUIT_AND_RESTART",
		"CALLTRAIN", "STOPCALLTRAIN", "DOTRAIN", "RETURN", "RETURNFORM":
		return true
	}
	return false
}
