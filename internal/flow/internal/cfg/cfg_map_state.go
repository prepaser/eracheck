package cfg

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func acquireEdgeLiveMapState(pool *flowstate.MapStatePool, source flowvalue.Env, liveness *AbstractLiveness, at, next int) flowstate.MapStateLease {
	if liveness == nil {
		return pool.AcquireMapState(source)
	}
	size := 0
	for name := range source {
		if abstractFactLiveOnEdge(name, liveness, at, next) {
			size++
		}
	}
	lease := pool.AcquireEmptyMapState(size)
	for name, value := range source {
		if abstractFactLiveOnEdge(name, liveness, at, next) {
			lease.Values[name] = value
		}
	}
	return lease
}
