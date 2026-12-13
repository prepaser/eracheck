package cfg

type ifElseBlock struct {
	branches  []int
	otherwise int
}

func applyLinearIfElseEdges(nodes []Node, edges []edgeSet) bool {
	if len(nodes) < 129 || len(nodes) != len(edges) {
		return false
	}
	type branch struct{ head, boundary, falseTarget, end int }
	var stack []ifElseBlock
	var branches []branch
	deepest := 0
	for i, node := range nodes {
		if len(edges[i].list()) > 1 || len(edges[i].list()) == 1 && edges[i].list()[0] != i+1 {
			return false
		}
		switch node.Command {
		case "IF":
			stack = append(stack, ifElseBlock{[]int{i}, -1})
			deepest = max(deepest, len(stack))
		case "ELSEIF", "ELSE":
			if len(stack) == 0 {
				return false
			}
			block := &stack[len(stack)-1]
			if block.otherwise >= 0 || block.branches[len(block.branches)-1]+1 == i {
				return false
			}
			if node.Command == "ELSEIF" {
				block.branches = append(block.branches, i)
			} else {
				block.otherwise = i
			}
		case "ENDIF":
			if len(stack) == 0 {
				return false
			}
			block := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if block.otherwise < 0 && block.branches[len(block.branches)-1]+1 == i || block.otherwise >= 0 && block.otherwise+1 == i {
				return false
			}
			for j, head := range block.branches {
				boundary, falseTarget := i, i
				if j+1 < len(block.branches) {
					boundary, falseTarget = block.branches[j+1], block.branches[j+1]
				} else if block.otherwise >= 0 {
					boundary, falseTarget = block.otherwise, block.otherwise+1
				}
				branches = append(branches, branch{head, boundary, falseTarget, i})
			}
		case "PPIF", "PPENDIF", "PPELSE", "PPELSEIF", "WHILE", "REPEAT", "FOR", "DO", "SELECTCASE", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "WEND", "REND", "NEXT", "LOOP", "ENDSELECT", "ENDCATCH", "ENDFUNC":
			return false
		}
	}
	if len(stack) != 0 || deepest < 64 {
		return false
	}
	starts := make([]int, len(nodes))
	routes := make([]int, len(nodes))
	for _, b := range branches {
		starts[b.boundary] = b.head
		routes[b.boundary] = b.end + 1
		if nodes[b.head].ConstantKnown {
			if nodes[b.head].Constant == 0 {
				edges[b.head].clear()
				edges[b.head].add(b.falseTarget)
			}
		} else {
			edges[b.head].add(b.falseTarget)
		}
	}
	for i := len(nodes) - 1; i >= 0; i-- {
		if routes[i] == 0 || routes[i] >= len(nodes) {
			continue
		}
		next := routes[i]
		if routes[next] != 0 && starts[next] < starts[i] {
			routes[i] = routes[next]
		}
	}
	for i := range nodes {
		for j := 0; j < len(edges[i].list()); j++ {
			target := edges[i].list()[j]
			if target < 0 || target >= len(nodes) || routes[target] == 0 || i <= starts[target] || i >= target {
				continue
			}
			edges[i].remove(target)
			if routes[target] < len(nodes) {
				edges[i].add(routes[target])
			}
			j--
		}
	}
	return true
}
