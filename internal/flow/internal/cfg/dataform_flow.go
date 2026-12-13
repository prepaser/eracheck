package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
)

func DataFormIsSoleEntry(nodes []Node, at int) bool {
	return floweval.RequiredDataForm(len(nodes), at, func(index int) string { return nodes[index].Command() })
}
