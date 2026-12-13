package initial

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAdditionalResourceGuardOrders(t *testing.T) {
	tests := []struct {
		name  string
		count int
		want  []int
	}{
		{"MAP_GET", 2, []int{0, 1}},
		{"MAP_SET", 3, []int{0, 1, 2}},
		{"MAP_GETKEYS", 3, []int{0, 1, 2}},
		{"MAP_FROMXML", 2, []int{0, 1}},
		{"DT_CELL_SET", 5, []int{0, 4, 1, 2, 3}},
		{"DT_COLUMN_REMOVE", 2, []int{0, 1}},
		{"DT_ROW_SET", 5, []int{0, 1, 2, 3, 4}},
		{"DT_SELECT", 4, []int{0, 1, 2, 3}},
		{"GSETCOLOR", 4, []int{0, 1, 2, 3}},
		{"GDRAWLINE", 5, []int{0, 1, 2, 3, 4}},
	}
	for _, test := range tests {
		order, absent, ok := additionalResourceGuardOrder(test.name, test.count, loaderResourceAbsent)
		if !ok || !reflect.DeepEqual(order, test.want) {
			t.Fatalf("%s order = %v, want %v", test.name, order, test.want)
		}
		if !reflect.DeepEqual(absent, []int{0}) {
			t.Fatalf("%s absent prefix = %v", test.name, absent)
		}
	}
}

func TestAdditionalResourceGuardUnknownKeepsPossibleOrder(t *testing.T) {
	order, possible, ok := additionalResourceGuardOrder("DT_CELL_SET", 5, loaderResourceUnknown)
	if !ok || !reflect.DeepEqual(order, possible) || !reflect.DeepEqual(order, []int{0, 4, 1, 2, 3}) {
		t.Fatalf("unknown resource order = %v, possible = %v", order, possible)
	}
}

func TestGraphicsCreationResourceOrders(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
	}{
		{"GCREATE", 3},
		{"GCREATEFROMFILE", 3},
		{"GLOAD", 2},
	} {
		absent, possible, ok := additionalResourceGuardOrder(test.name, test.count, loaderResourceAbsent)
		if !ok || !reflect.DeepEqual(absent, possible) || !reflect.DeepEqual(absent, resourceAllOrder(test.count)) {
			t.Fatalf("%s absent order = %v, possible = %v", test.name, absent, possible)
		}
		present, skipped, ok := additionalResourceGuardOrder(test.name, test.count, loaderResourcePresent)
		if !ok || !reflect.DeepEqual(present, []int{0}) || !reflect.DeepEqual(skipped, []int{0}) {
			t.Fatalf("%s present order = %v, skipped = %v", test.name, present, skipped)
		}
	}
}

func TestAdditionalResourceCreationStates(t *testing.T) {
	for _, test := range []struct {
		name   string
		family string
		state  loaderResourceState
	}{
		{"MAP_CREATE", "map:", loaderResourcePresent},
		{"DT_CREATE", "dt:", loaderResourcePresent},
		{"GCREATE", "graphics:", loaderResourceUnknown},
		{"GCREATEFROMFILE", "graphics:", loaderResourceUnknown},
		{"GLOAD", "graphics:", loaderResourceUnknown},
	} {
		family, state, ok := additionalResourceCreationState(test.name)
		if !ok || family != test.family || state != test.state {
			t.Fatalf("%s creation = (%q, %v, %v)", test.name, family, state, ok)
		}
	}
	if _, _, ok := additionalResourceCreationState("MAP_SET"); ok {
		t.Fatal("non-creation method was classified as a resource creation")
	}
}

func TestGraphicsCreationState(t *testing.T) {
	tests := []struct {
		expr string
		mode string
		want loaderResourceState
	}{
		{`GCREATE(0,10,10)`, "TEXTRENDERER", loaderResourcePresent},
		{`GCREATE(2147483648,10,10)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GCREATE(-1,10,10)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GCREATE(0,8192,8192)`, "GRAPHICS", loaderResourcePresent},
		{`GCREATE(0,0,10)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GCREATE(0,8193,10)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GCREATE(0,10,10)`, "WINAPI", loaderResourceUnknown},
		{`GCREATE(0,USER_W,10)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GLOAD(0,1)`, "TEXTRENDERER", loaderResourceUnknown},
		{`GCREATEFROMFILE(0,"x",0)`, "TEXTRENDERER", loaderResourceUnknown},
	}
	for _, test := range tests {
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, test.expr)
		if !ok {
			t.Fatalf("%s did not parse", test.expr)
		}
		node, ok := store.Node(id)
		if !ok {
			t.Fatalf("%s call node missing", test.expr)
		}
		got := graphicsCreationState(store.Symbol(node.Symbol()), &store, store.Args(node), test.mode)
		if got != test.want {
			t.Errorf("%s mode %s = %v, want %v", test.expr, test.mode, got, test.want)
		}
	}
}

func TestMultiResourceArgumentOrders(t *testing.T) {
	tests := []struct {
		name   string
		count  int
		states []loaderResourceState
		want   []int
	}{
		{"GDRAWG", 5, []loaderResourceState{loaderResourceAbsent}, []int{0}},
		{"GDRAWG", 5, []loaderResourceState{loaderResourcePresent, loaderResourceAbsent}, []int{0, 1}},
		{"GDRAWG", 5, []loaderResourceState{loaderResourcePresent, loaderResourcePresent}, []int{0, 1, 2, 3, 4}},
		{"GDRAWGWITHMASK", 5, []loaderResourceState{loaderResourcePresent, loaderResourcePresent, loaderResourceAbsent}, []int{0, 1, 2}},
		{"GDRAWGWITHMASK", 5, []loaderResourceState{loaderResourcePresent, loaderResourcePresent, loaderResourcePresent}, []int{0, 1, 2}},
		{"GDRAWGWITHROTATE", 5, []loaderResourceState{loaderResourceUnknown}, []int{0}},
		{"GDRAWSPRITE", 4, []loaderResourceState{loaderResourcePresent, loaderResourceUnknown}, []int{0, 1}},
	}
	for _, test := range tests {
		got, ok := multiResourceArgumentOrder(test.name, test.count, test.states)
		if !ok || !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s order = %v, want %v (ok=%v)", test.name, got, test.want, ok)
		}
	}
	if _, ok := multiResourceArgumentOrder("GSETCOLOR", 4, nil); ok {
		t.Fatal("single-resource method accepted as multi-resource")
	}
	if got := multiResourceArgumentFamily("GDRAWSPRITE", 1); got != "sprite:" {
		t.Fatalf("sprite resource family = %q", got)
	}
}
