package flow

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type projectIR struct {
	root                  string
	options               Options
	runtime               model.RuntimeSettings
	namePolicy            pkpolicy.NamePolicy
	syntaxPolicy          pkpolicy.SyntaxPolicy
	result                *flowproof.WorkResult
	files                 []string
	cfgReportFunctions    map[string]map[int]bool
	loadedSources         []model.SourceFile
	uncertainBuiltinNames map[string]bool
	sourcesIncomplete     bool
	sources               map[string]flowir.Source

	verificationContext      *graph.Context
	verificationContextReady bool

	functions              map[string]flowir.Function
	invalidFunctionHeaders map[flowir.Location]bool
	calls                  []flowcall.Call
	dynamicCallArguments   map[model.StatementID][]model.Argument
	checkedCalls           map[string]struct{}
	callEvents             []flowcall.CallEventRef
	exprRefs               []flowcall.ExprRef
	cycleExprRefs          []flowcall.ExprRef
	formRefs               []flowcall.FormRef
	declarationValidity    map[model.StatementID]bool
	parseFailures          map[model.StatementID]bool
	declarationBindings    map[model.StatementID]model.VariableSymbol
	configBindings         map[model.StatementID]proofsource.ConstDeclarationEvidence
	globalConfig           flowcertificate.ConfigConstants
	constantBase           map[string]int

	macros                      map[string]string
	variableSizes               map[string][]int
	csvNameTables               model.NameTables
	erdNameTables               model.NameTables
	functionLocalDimensions     map[string]map[string][]int
	functionLocalDecls          map[string]map[string]flowir.LocalDecl
	aliases                     map[string]map[string]int
	globalDecls                 map[string]flowir.GlobalDecl
	encodings                   encodingSummary
	lazy                        lazyManifest
	activeBuiltins              map[string]bool
	functionSummaries           map[string]flowcall.Summary
	sourceView                  *flowir.ModelStatementView
	runtimeProof                *flowcertificate.SourceAuthorities
	dynamicExpressions          *flowir.Arena
	cfgScratch                  flowcfg.Frame
	formFiles                   []string
	formFilesReady              bool
	formDiscoveryFilters        map[string]map[string]bool
	formDiscoveryFunctionTotals map[string]int
	metrics                     flowreport.Metrics
	autoConvertArgs             bool
	allowOmittedArgs            bool
	stageTimer                  *stagemetrics.Collector
	returnRegionPlans           map[string]*flowproof.ReturnRegionPlan
	returnRegionGates           map[string]proofloop.ReturnRegionsGate
}
