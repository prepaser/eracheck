package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoaderCallHasEagerLiteralFault(t *testing.T) {
	for _, test := range []struct {
		name string
		expr string
		want bool
	}{
		{name: "invalid regex", expr: `STRCOUNT("x", "(")`, want: true},
		{name: "valid regex", expr: `STRCOUNT("x", ".")`, want: false},
		{name: "dynamic regex", expr: `STRCOUNT("x", USER_PATTERN)`, want: false},
		{name: "other method", expr: `CONVERT("x", "(")`, want: false},
		{name: "invalid constant base", expr: `CONVERT(++X, 1+2)`, want: true},
		{name: "valid constant base", expr: `CONVERT(++X, 1+1)`, want: false},
		{name: "dynamic base", expr: `CONVERT(++X, USER_BASE+2)`, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := model.NewExprStore()
			id, ok := model.ParseExpression(&store, test.expr)
			if !ok {
				t.Fatal("expression did not parse")
			}
			node, ok := store.Node(id)
			if !ok {
				t.Fatal("call node missing")
			}
			if got := loaderCallHasEagerLiteralFault(store.Symbol(node.Symbol()), &store, store.Args(node)); got != test.want {
				t.Fatalf("fault = %v, want %v", got, test.want)
			}
		})
	}
}

func TestLoaderPureIntegerRequiresPureOperands(t *testing.T) {
	for _, test := range []struct {
		source string
		value  int
		known  bool
	}{
		{"1+2*3", 7, true},
		{"-(1+2)", -3, true},
		{"~0", -1, true},
		{"1&&2", 1, true},
		{"0!&1", 1, true},
		{"1!|0", 0, true},
		{"0&&(1/0)", 0, false},
		{"1||USER_N", 0, false},
		{"1+USER_N", 0, false},
		{"1/0", 0, false},
		{"1?2#3", 0, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			store := model.NewExprStore()
			id, ok := model.ParseExpression(&store, test.source)
			if !ok {
				t.Fatal("expression did not parse")
			}
			got, known := loaderPureInteger(&store, id)
			if known != test.known || known && got != test.value {
				t.Fatalf("value=%d known=%v; want value=%d known=%v", got, known, test.value, test.known)
			}
		})
	}
}
