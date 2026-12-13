package lineage

// RuntimeStraightLineEdges identifies source-authenticated edges whose destination has exactly one predecessor.
func RuntimeStraightLineEdges(cfg CFGCertificate) []bool {
	if !runtimeCFGSourceMatches(cfg) {
		return nil
	}
	compiled := Compile(runtimeFactConservativeCFG(cfg))
	if compiled == nil {
		return nil
	}
	offsets, targets, _ := compiled.CSR()
	if len(offsets) < len(cfg.Nodes)+1 {
		return nil
	}
	incoming := make([]int, len(cfg.Nodes))
	for _, target := range targets {
		if int(target) < len(incoming) {
			incoming[target]++
		}
	}
	result := make([]bool, len(cfg.Nodes))
	for at := 0; at+1 < len(cfg.Nodes); at++ {
		start, end := offsets[at], offsets[at+1]
		result[at] = end == start+1 && int(targets[start]) == at+1 && incoming[at+1] == 1
	}
	return result
}
