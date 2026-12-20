package lineage

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestOutputContextCacheBounds(t *testing.T) {
	c := outputContextCache{functions: make(map[outputFunctionKey]*outputFunctionView)}
	view := &outputFunctionView{}
	for i := 0; i <= outputCacheEntries; i++ {
		key := outputFunctionKey{owner: strconv.Itoa(i)}
		c.store(key, view)
	}
	if len(c.functions) != outputCacheEntries || c.functions[outputFunctionKey{owner: "0"}] != nil {
		t.Fatal("oldest function was not evicted")
	}
	large := &outputFunctionView{function: engine.SummaryFunction{SourceLines: make([]source.FunctionLine, outputCacheWeight)}}
	event := outputFunctionKey{owner: "\x00event"}
	c.store(event, large)
	if len(c.functions) != 1 || c.functions[event] != large {
		t.Fatal("large event should be retained alone")
	}
	next := outputFunctionKey{owner: "next"}
	c.store(next, view)
	if len(c.functions) != 1 || c.functions[next] != view || c.weight != 1 {
		t.Fatal("large event should be evicted on the next insertion")
	}
}
