package state

import (
	"reflect"
	"testing"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestMapStateLeaseReusesClearedSlot(t *testing.T) {
	metrics := &flowreport.Metrics{}
	pool := &MapStatePool{MapLeaseMetrics: metrics}
	first := pool.AcquireMapState(flowvalue.Env{"OLD": flowvalue.Constant(1)})
	first.State()["TRANSIENT"] = flowvalue.Constant(2)
	first.Release()

	second := pool.AcquireMapState(flowvalue.Env{"NEW": flowvalue.Constant(3)})
	if len(pool.mapLeaseStates) != 1 {
		t.Fatalf("lease slots = %d, want 1", len(pool.mapLeaseStates))
	}
	values := second.State()
	if len(values) != 1 || !values["NEW"].IsConstant() {
		t.Fatalf("reused state = %#v", values)
	}
	for _, name := range []string{"OLD", "TRANSIENT"} {
		if _, stale := values[name]; stale {
			t.Fatalf("reused state retained %s: %#v", name, values)
		}
	}
	second.Release()
	if metricUint(metrics, "mapLeaseAcquires") != 2 || metricUint(metrics, "mapLeaseReuses") != 1 ||
		metricUint(metrics, "mapLeaseReleases") != 2 || metricUint(metrics, "mapLeasePeak") != 1 {
		t.Fatalf("lease metrics = %+v", metrics)
	}

	mustPanicMapLease(t, func() { first.State() })
}

func TestMapStateLeaseRejectsInvalidOwnership(t *testing.T) {
	firstPool := &MapStatePool{}
	secondPool := &MapStatePool{}
	lease := firstPool.AcquireMapState(flowvalue.Env{"X": flowvalue.Constant(1)})
	mustPanicMapLease(t, func() { secondPool.ReleaseMapState(&lease) })
	lease.Release()
	mustPanicMapLease(t, func() { lease.Release() })
}

func TestMapStateLeaseResetInvalidatesOutstandingLease(t *testing.T) {
	scratch := &MapStatePool{}
	lease := scratch.AcquireMapState(flowvalue.Env{"OLD": flowvalue.Constant(1)})
	scratch.Reset()
	mustPanicMapLease(t, func() { lease.State() })

	reused := scratch.AcquireMapState(flowvalue.Env{"NEW": flowvalue.Constant(2)})
	defer reused.Release()
	mustPanicMapLease(t, func() { lease.State() })
	values := reused.State()
	if len(values) != 1 || !values["NEW"].IsConstant() {
		t.Fatalf("state after reset = %#v", values)
	}
	if _, found := values["OLD"]; found {
		t.Fatalf("state after reset retained OLD: %#v", values)
	}
}

func TestMapPoolDropsSurplusAfterSmallerFunction(t *testing.T) {
	pool := &MapStatePool{}
	for range 1024 {
		pool.AcquireEmptyMapState(1)
	}
	pool.Reset()
	pool.AcquireEmptyMapState(1)
	pool.Reset()
	if len(pool.mapLeaseStates) >= 1024 {
		t.Fatal("pool retained the large function's maps")
	}
	pool.Release()
	pool.AcquireEmptyMapState(4096)
	pool.Reset()
	if len(pool.mapLeaseStates) != 0 {
		t.Fatal("pool retained an oversized map")
	}
}

func TestMapStateLeaseReleaseMapStatesInvalidatesOutstandingLease(t *testing.T) {
	scratch := &MapStatePool{}
	lease := scratch.AcquireMapState(flowvalue.Env{"X": flowvalue.Constant(1)})
	scratch.Release()
	mustPanicMapLease(t, func() { lease.State() })
	if scratch.mapLeaseStates != nil || scratch.mapLeaseFree != nil {
		t.Fatalf("released lease pool remains: %#v", scratch)
	}
	next := scratch.AcquireEmptyMapState(0)
	defer next.Release()
	mustPanicMapLease(t, func() { lease.State() })
}

func metricUint(metrics *flowreport.Metrics, name string) uint64 {
	return reflect.ValueOf(metrics).Elem().FieldByName(name).Uint()
}

func mustPanicMapLease(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	run()
}
