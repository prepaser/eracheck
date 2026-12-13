package cfg

import (
	"reflect"
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestMeasuredPropagationRecordsSelectedBackend(t *testing.T) {
	nodes := []Node{stateBackendNode("RETURN")}
	edges := []flowgraph.EdgeSet{{}}
	metrics := &flowreport.Metrics{}
	PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, flowvalue.Env{}, nil, nil, AbstractCFGPropagationOptions{
		Metrics: metrics, Hooks: EmptyCFGHooks{},
	})
	if metricUintFromReport(metrics, "mapFunctions") != 1 || metricUintFromReport(metrics, "mapNodes") != 1 {
		t.Fatalf("map metrics = %+v", metrics)
	}
}

func metricUintFromReport(metrics *flowreport.Metrics, name string) uint64 {
	field := reflect.ValueOf(metrics).Elem().FieldByName(name)
	if !field.IsValid() || field.Kind() != reflect.Uint64 {
		return 0
	}
	return field.Uint()
}
