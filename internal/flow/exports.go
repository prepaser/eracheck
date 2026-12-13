package flow

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
)

func AnalysisMetrics(result Result) []AnalysisMetric {
	return flowreport.AnalysisMetrics(result)
}
func BuiltinSpecs() []contracts.BuiltinSpec {
	return flowir.BuiltinSpecs()
}

type FactID = flowstate.FactID
type FactKey = flowstate.FactKey
type Result = flowreport.Result

const UnknownWriteAll = flowcall.UnknownWriteAll
const UnknownWriteArrayElements = flowcall.UnknownWriteArrayElements
const UnknownWriteEngine = flowcall.UnknownWriteEngine
const UnknownWriteGlobals = flowcall.UnknownWriteGlobals

type UnknownWriteMask = flowcall.UnknownWriteMask

const UnknownWriteReferences = flowcall.UnknownWriteReferences
