package graph

import "slices"

type EdgeSet struct {
	First  int32 `json:"-"`
	Second int32 `json:"-"`
	Extra  []int `json:"-"`
	Count  int   `json:"-"`
}

func NewCFGEdgeSet(targets ...int) EdgeSet {
	var edges EdgeSet
	for _, target := range targets {
		edges.Add(target)
	}
	return edges
}

func (e EdgeSet) SameOrder(other EdgeSet) bool {
	return e.Count == other.Count && e.First == other.First && e.Second == other.Second && slices.Equal(e.Extra, other.Extra)
}

func (e EdgeSet) Clone() EdgeSet {
	e.Extra = slices.Clone(e.Extra)
	return e
}

func (e *EdgeSet) Add(target int) {
	if e.Has(target) {
		return
	}
	e.append(target)
}

func (e *EdgeSet) append(target int) {
	switch e.Count {
	case 0:
		e.First = int32(target)
	case 1:
		e.Second = int32(target)
	default:
		e.Extra = append(e.Extra, target)
	}
	e.Count++
}

func (e *EdgeSet) AddAll(targets []int) {
	if e.Count+len(targets) <= 16 {
		for _, target := range targets {
			e.Add(target)
		}
		return
	}
	seen := make(map[int]struct{}, e.Count+len(targets))
	for i := 0; i < e.Count; i++ {
		seen[e.At(i)] = struct{}{}
	}
	for _, target := range targets {
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			e.append(target)
		}
	}
}

func (e *EdgeSet) Remove(target int) {
	index := -1
	for i := 0; i < e.Count; i++ {
		if e.At(i) == target {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	for i := index; i < e.Count-1; i++ {
		e.Set(i, e.At(i+1))
	}
	e.Count--
	switch e.Count {
	case 0:
		e.First = 0
	case 1:
		e.Second = 0
	default:
		if len(e.Extra) > e.Count-2 {
			e.Extra[len(e.Extra)-1] = 0
			e.Extra = e.Extra[:e.Count-2]
		}
	}
}

func (e *EdgeSet) Clear() {
	e.First, e.Second, e.Extra, e.Count = 0, 0, nil, 0
}

func (e EdgeSet) Has(target int) bool {
	if e.Count > 0 && int(e.First) == target || e.Count > 1 && int(e.Second) == target {
		return true
	}
	return slices.Contains(e.Extra, target)
}

func (e EdgeSet) Len() int {
	return e.Count
}

func (e EdgeSet) At(index int) int {
	switch index {
	case 0:
		return int(e.First)
	case 1:
		return int(e.Second)
	default:
		return e.Extra[index-2]
	}
}

func (e *EdgeSet) Set(index, target int) {
	switch index {
	case 0:
		e.First = int32(target)
	case 1:
		e.Second = int32(target)
	default:
		e.Extra[index-2] = target
	}
}

func (e EdgeSet) Targets() []int {
	switch e.Count {
	case 0:
		return nil
	case 1:
		return []int{int(e.First)}
	case 2:
		return []int{int(e.First), int(e.Second)}
	default:
		out := make([]int, 0, e.Count)
		out = append(out, int(e.First), int(e.Second))
		return append(out, e.Extra...)
	}
}
