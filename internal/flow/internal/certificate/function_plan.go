package certificate

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type SummaryKernelPlan struct {
	Cfg   graph.CFGCertificate            `json:"-"`
	Calls map[int][]pksummary.SummaryCall `json:"-"`
}
