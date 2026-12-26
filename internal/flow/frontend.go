package flow

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type preprocessedSourceLine struct {
	flowir.ParsedSourceLine
	ir               flowir.Statement
	cfgCommand       model.CFGCommand
	conditionalDepth int
	sifBreak         bool
	analyze          bool
}

type stageContext struct {
	project *projectIR
	source  *model.SourceFile
	result  *flowproof.WorkResult
}

type scopeView struct {
	stageContext
}

type flowChecker struct {
	stageContext
}

type structureAnalyzer struct {
	stageContext
}

func (s structureAnalyzer) FinishFunction(stack []flowcfg.Block) []flowcfg.Block {
	return flowproof.FinishFunctionBlocks(s.result, stack)
}

func (s structureAnalyzer) FinishFile(stack []flowcfg.Block) {
	flowproof.FinishBlocks(s.result, stack)
}

func (s structureAnalyzer) ConsumeBoundary(analysis *orderedAnalysis, src preprocessedSourceLine) bool {
	switch src.St.Kind {
	case model.StatementFunction:
		s.ConsumeFunctionBoundary(analysis, src)
		return true
	case model.StatementLabel:
		s.ConsumeLabelBoundary(analysis, src)
		return true
	default:
		return false
	}
}

func (s structureAnalyzer) ConsumeFunctionBoundary(analysis *orderedAnalysis, src preprocessedSourceLine) {
	if analysis.cur != nil {
		flowproof.CheckFunctionParamDeclarationsIn(s.result, *analysis.cur,
			flowproof.FormalConstantValues(analysis.constValues, analysis.locals, s.project.globalDecls, s.project.namePolicy),
			floweval.ExpressionStringTypeContext{Engine: s.project.options.Engine, Policy: s.project.namePolicy, Funcs: analysis.scope.FunctionsFor(), Custom: s.project.options.Builtins},
			contracts.StringIndexContractWithDeclarationsAndAliases(
				s.project.csvNameTables, s.project.erdNameTables,
				func(name string) (model.ValueDeclaration, bool) {
					return flowproof.FormalStringIndexDeclaration(name, analysis.locals, s.project.globalDecls, s.project.namePolicy)
				},
				s.project.aliases,
				s.project.options.Engine,
			))
	}
	analysis.stack = s.FinishFunction(analysis.stack)
	candidate := s.FunctionBoundaryCandidate(src)
	s.ResolveFunctionBoundary(analysis, &candidate)
	if analysis.publishCur {
		candidate, _ = analysis.scope.Function(src.St.Name)
	}
	analysis.cur = &candidate
	analysis.headerOpen = true
	s.InitializeFunctionScope(analysis, candidate)
	analysis.dead = false
	fn, _ := analysis.source.FunctionAtHeader(src.ID)
	analysis.structureUncertain = fn.StructureUncertain
	analysis.flowUncertain = fn.FlowUncertain
}

func (s structureAnalyzer) FunctionBoundaryCandidate(src preprocessedSourceLine) flowir.Function {
	candidate := flowir.Function{Name: src.St.Name, At: src.At, Labels: map[string]flowir.Location{}, Definite: s.project.options.Defines != nil || src.conditionalDepth == 0}
	if src.conditionalDepth > 0 || src.ir.UncertainOperands() {
		candidate.Definite = false
		candidate.Ambiguous = true
	}
	flowproof.ApplyFunctionHeader(&candidate, src.ir.FunctionHeader(), s.project.namePolicy)
	candidate.ParamCount = len(candidate.ParamStrings)
	candidate.ParamRefs = make([]bool, candidate.ParamCount)
	candidate.ParamPrivate = make([]bool, candidate.ParamCount)
	candidate.ParamConst = make([]bool, candidate.ParamCount)
	candidate.ParamDims = make([][]int, candidate.ParamCount)
	if name, ok := s.project.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, candidate.Name); ok {
		if declared, exists := s.project.functions[name]; exists && declared.At == candidate.At && len(declared.ParamPrivate) == candidate.ParamCount {
			copy(candidate.ParamPrivate, declared.ParamPrivate)
			copy(candidate.ParamBindingUnknown, declared.ParamBindingUnknown)
		}
	}
	return candidate
}

func (s structureAnalyzer) ResolveFunctionBoundary(analysis *orderedAnalysis, candidate *flowir.Function) {
	k, ok := s.project.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, candidate.Name)
	if !ok {
		analysis.publishCur = false
		return
	}
	old, ok := analysis.scope.Function(k)
	analysis.publishCur = !ok
	if !ok || flowir.EventFunctionForRuntime(s.project.namePolicy, s.project.options.Engine, candidate.Name) {
		if ok {
			old.Definite = old.Definite || candidate.Definite
		}
		return
	}
	provider, resolved := s.project.lazy.Resolves(k, old.At.File, s.source.Path)
	if resolved && provider == lazyPath("", s.source.Path) {
		candidate.Duplicate = true
		analysis.publishCur = true
		return
	}
	old.Ambiguous = old.Ambiguous || !resolved
	old.Duplicate = true
	old.Definite = old.Definite || candidate.Definite
}

func (s structureAnalyzer) InitializeFunctionScope(analysis *orderedAnalysis, candidate flowir.Function) {
	analysis.decls = map[string]flowir.Location{}
	analysis.constValues = flowproof.CopyConstantScope(analysis.constValues, analysis.constantBase)
	analysis.configConstants.Reset(s.project.globalConfig)
	for _, parameter := range candidate.ParamNames {
		delete(analysis.constValues, parameter)
		analysis.configConstants.Shadow(parameter)
	}
	analysis.locals = map[string]flowir.LocalDecl{}
	analysis.rangeEvidence = map[string]proofsource.ArrayDeclarationWitness{}
	analysis.constEvidence = map[string]proofsource.ConstDeclarationEvidence{}
	analysis.constEvidenceInvalid = map[string]bool{}
	for i, name := range candidate.ParamNames {
		if name != "ARG" && name != "ARGS" {
			continue
		}
		_, index, ok := flowproof.LiteralIndex(candidate.ParamTerms[i])
		if !ok {
			continue
		}
		decl := analysis.locals[name]
		if len(decl.Dims) == 0 || decl.Dims[0] <= index {
			decl.Dims = []int{index + 1}
		}
		decl.String = name == "ARGS"
		decl.UnknownArray = true
		analysis.locals[name] = decl
	}
}

func (s structureAnalyzer) ConsumeLabelBoundary(analysis *orderedAnalysis, src preprocessedSourceLine) {
	st, at := src.St, src.At
	analysis.headerOpen = false
	if analysis.cur == nil {
		return
	}
	k, ok := s.project.namePolicy.Normalize(pkpolicy.NameLabels, st.Name)
	if !ok {
		return
	}
	if _, ok := analysis.cur.Labels[k]; !ok {
		analysis.cur.Labels[k] = at
	}
	targets := s.source.Targets
	owner, ownerOK := s.project.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, analysis.cur.Name)
	if ownerOK {
		analysis.dead = analysis.dead && !targets[owner][k]
	}
}

func (c scopeView) Function(name string) (flowir.Function, bool) {
	name, ok := c.project.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, name)
	if !ok {
		return flowir.Function{}, false
	}
	value, ok := c.project.functions[name]
	return value, ok
}

func (c scopeView) Global(name string) flowir.GlobalDecl {
	return c.project.globalDecls[flowir.StateName(c.project.namePolicy, pkpolicy.NameVariables, name)]
}
