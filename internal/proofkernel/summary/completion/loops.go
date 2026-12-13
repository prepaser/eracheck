package completion

import "math/big"

type Graph interface {
	Successors(int) []int
	IsNonReturning(int) bool
	Size() int
}

type Loop struct {
	Head, Next, Body, After int
	Counter                 string
	Bounds                  [3]string
	Empty                   bool
}

func RangeSafe(start, end, step int) (empty, safe bool) {
	if step == 0 || step > 0 && end <= start || step < 0 && end >= start {
		return true, true
	}
	startValue := big.NewInt(int64(start))
	distance := new(big.Int).Sub(big.NewInt(int64(end)), startValue)
	stepValue := big.NewInt(int64(step))
	if step < 0 {
		distance.Neg(distance)
		stepValue.Neg(stepValue)
	}
	count, remainder := new(big.Int).QuoRem(distance, stepValue, new(big.Int))
	if remainder.Sign() != 0 {
		count.Add(count, big.NewInt(1))
	}
	final := new(big.Int).Mul(count, big.NewInt(int64(step)))
	final.Add(final, startValue)
	max := int64(^uint(0) >> 1)
	min := -max - 1
	return false, final.IsInt64() && final.Int64() >= min && final.Int64() <= max
}

func LoopEdges(graph Graph, loop Loop) bool {
	if graph == nil || loop.Head < 0 || loop.Next < 0 || loop.Head >= graph.Size() || loop.Next >= graph.Size() {
		return false
	}
	var headBody, headAfter, nextBack, nextAfter bool
	for _, target := range graph.Successors(loop.Head) {
		headBody = headBody || target == loop.Body
		headAfter = headAfter || target == loop.After
		if target != loop.Body && target != loop.After {
			return false
		}
	}
	for _, target := range graph.Successors(loop.Next) {
		nextBack = nextBack || target == loop.Head
		nextAfter = nextAfter || target == loop.After
		if target != loop.Head && target != loop.After {
			return false
		}
	}
	return (headBody || loop.Empty) && (headAfter || nextAfter || loop.After >= graph.Size()) && nextBack
}

func Reachable(graph Graph, loops []Loop) []bool {
	if graph == nil || graph.Size() == 0 {
		return nil
	}
	emptyHeads := make(map[int]bool)
	for _, loop := range loops {
		if loop.Empty {
			emptyHeads[loop.Head] = true
		}
	}
	reachable := make([]bool, graph.Size())
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(reachable) || reachable[at] {
			continue
		}
		reachable[at] = true
		if graph.IsNonReturning(at) {
			continue
		}
		for _, target := range graph.Successors(at) {
			if emptyHeads[at] && target == at+1 {
				continue
			}
			work = append(work, target)
		}
	}
	return reachable
}

func Acyclic(graph Graph, reachable []bool, backedges map[int]int) bool {
	color := make([]uint8, len(reachable))
	var visit func(int) bool
	visit = func(at int) bool {
		if at < 0 || at >= len(reachable) || !reachable[at] {
			return true
		}
		if color[at] == 1 {
			return false
		}
		if color[at] == 2 {
			return true
		}
		color[at] = 1
		for _, next := range graph.Successors(at) {
			if target, allowed := backedges[at]; allowed && target == next {
				continue
			}
			if !visit(next) {
				return false
			}
		}
		color[at] = 2
		return true
	}
	return visit(0)
}

func Enclosing(at int, loops []Loop) (Loop, bool) {
	for _, loop := range loops {
		if at > loop.Head && at <= loop.Next {
			return loop, true
		}
	}
	return Loop{}, false
}
