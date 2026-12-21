package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
)

func AnalysisMetrics(result Result) []AnalysisMetric {
	return flowreport.AnalysisMetrics(result)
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
