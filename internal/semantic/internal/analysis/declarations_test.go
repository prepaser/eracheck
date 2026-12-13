package analysis

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestParseDeclaration(t *testing.T) {
	tests := []struct {
		source string
		want   model.DeclarationSyntax
	}{
		{"#DIM CONST VALUES, 1 + SIZE = 1, FUNC(2, 3)", model.DeclarationSyntax{
			Command: "#DIM", Name: "VALUES", DimensionSource: " 1 + SIZE", DimensionCount: 1,
			InitializerSource: "1, FUNC(2, 3)", InitializerCount: 2, Modifiers: model.DeclarationConst,
			HasInitializer: true, Recognized: true,
		}},
		{"#DIMS REF TABLE,0, 0", model.DeclarationSyntax{
			Command: "#DIMS", Name: "TABLE", DimensionSource: "0, 0", DimensionCount: 2,
			Modifiers: model.DeclarationRef, Recognized: true,
		}},
		{"#LOCALSIZE 1 + LIMIT", model.DeclarationSyntax{
			Command: "#LOCALSIZE", Size: "1 + LIMIT", Recognized: true,
		}},
		{"#DIM CONST CONST VALUE", model.DeclarationSyntax{
			Command: "#DIM", Name: "VALUE", Modifiers: model.DeclarationConst,
			RepeatedModifiers: model.DeclarationConst, Recognized: true,
		}},
		{"#DIM VALUE EXTRA", model.DeclarationSyntax{
			Command: "#DIM", Name: "VALUE", UnexpectedSource: true, Recognized: true,
		}},
		{"PRINTL value", model.DeclarationSyntax{Command: "PRINTL"}},
	}
	for _, test := range tests {
		t.Run(test.source, func(t *testing.T) {
			if got := model.ParseDeclaration(test.source); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %#v, want %#v", got, test.want)
			}
		})
	}
}

func FuzzParseDeclaration(f *testing.F) {
	for _, source := range []string{"", "#DIM", "#DIM CONST A,2=1,2", "#LOCALSIZE 1", "#DIMS 이름,2"} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		declaration := model.ParseDeclaration(source)
		if declaration.Recognized && declaration.Command != "#DIM" && declaration.Command != "#DIMS" &&
			declaration.Command != "#LOCALSIZE" && declaration.Command != "#LOCALSSIZE" {
			t.Fatalf("recognized unsupported command %q", declaration.Command)
		}
	})
}
