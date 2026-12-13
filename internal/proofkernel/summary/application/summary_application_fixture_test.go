package application

import (
	"strconv"

	pkvalueowner "github.com/prepaser/eracheck/internal/proofkernel/value"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func literalApplicationFixture(name string, value int) engine.SummaryCallCapability {
	function := engine.SummaryFunction{Name: name, Header: "@" + name, RequestCapability: true,
		CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + strconv.Itoa(value)}}},
		ClaimReturn: pkvalueowner.Constant(value), ClaimMayReturn: true, ClaimPure: true}
	cap := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)[name].Capability
	return engine.SummaryCallCapability{Capability: cap, Revision: cap.SourceRevision()}
}

func parameterizedApplicationFixture(name string) engine.SummaryCallCapability {
	function := engine.SummaryFunction{Name: name, Header: "@" + name + "(ARG = 100)", RequestCapability: true,
		Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
		ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimMayReturn: true, ClaimPure: true}
	cap := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)[name].Capability
	return engine.SummaryCallCapability{Capability: cap, Revision: cap.SourceRevision()}
}
