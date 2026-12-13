package analysis

import "github.com/prepaser/eracheck/internal/model"

type functionContext struct {
	function               string
	current                *model.FunctionSymbol
	publish                int
	locals                 map[string]int
	declared               map[string]model.Location
	declaredNames          map[string]string
	declaredLabels         map[string]model.Location
	declaredLabelNames     map[string]string
	blocks                 []semanticBlock
	headerOpen             bool
	implicitArgumentWarned map[string]bool
	constants              map[string]int
	stringConstants        map[string]string
}

func (c *functionContext) resetFile() {
	*c = functionContext{publish: -1}
}

func (c *functionContext) begin(name string, symbol *model.FunctionSymbol, publish int) {
	constants, blocks := c.constants, c.blocks[:0]
	stringConstants := c.stringConstants
	*c = functionContext{
		function: name, current: symbol, publish: publish, headerOpen: true,
		locals:                 map[string]int{},
		declared:               map[string]model.Location{},
		declaredNames:          map[string]string{},
		declaredLabels:         map[string]model.Location{},
		declaredLabelNames:     map[string]string{},
		implicitArgumentWarned: map[string]bool{},
		blocks:                 blocks,
		constants:              constants,
		stringConstants:        stringConstants,
	}
}
