package initial

import (
	"reflect"
	"testing"
)

func TestNativeLoaderArgumentOrder(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
		want  []int
	}{
		{"REPLACE", 4, []int{0, 3, 1, 2}},
		{"XML_REPLACE", 3, []int{2, 0, 1}},
		{"XML_REPLACE", 4, []int{2, 0, 1, 3}},
		{"XML_SET", 5, []int{0, 1, 3, 4, 2}},
		{"FINDELEMENT", 5, []int{2, 3, 4, 0, 1}},
		{"STRJOIN", 4, []int{1, 2, 3, 0}},
		{"INRANGEARRAY", 5, []int{1, 2, 3, 4, 0}},
		{"MATCH", 4, []int{2, 3, 0, 1}},
	} {
		if got := NativeLoaderArgumentOrder(test.name, test.count); !reflect.DeepEqual(got, test.want) {
			t.Fatalf("%s(%d) = %v, want %v", test.name, test.count, got, test.want)
		}
	}
}

func TestNativeLoaderAbsentResourceStopsDependentArguments(t *testing.T) {
	for _, name := range []string{"XML_GET", "XML_SET", "DT_CELL_GET", "DT_COLUMN_ADD", "DT_TOXML"} {
		want := []int{0}
		if got := NativeLoaderResourceOrder(name, 5, loaderResourceAbsent); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s absent order = %v", name, got)
		}
	}
	if got := NativeLoaderResourceOrder("XML_REPLACE", 4, loaderResourceAbsent); !reflect.DeepEqual(got, []int{2, 0}) {
		t.Fatalf("XML_REPLACE absent order = %v", got)
	}
	if got := NativeLoaderResourceOrder("XML_REPLACE", 2, loaderResourceAbsent); !reflect.DeepEqual(got, []int{1, 0}) {
		t.Fatalf("XML_REPLACE(2) absent order = %v", got)
	}
}

func TestNativeLoaderUnknownResourceIsNotDefinite(t *testing.T) {
	if _, definite := NativeLoaderResourcePlan("XML_GET", 4, loaderResourceUnknown); definite {
		t.Fatal("unknown resource path was marked definite")
	}
	if _, definite := NativeLoaderResourcePlan("REPLACE", 4, loaderResourceUnknown); definite {
		t.Fatal("non-resource order was marked definite")
	}
}
