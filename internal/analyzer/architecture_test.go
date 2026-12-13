package analyzer

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSharedIRRecordsHaveNoDirectPointerInterfaceOrFuncFields(t *testing.T) {
	for _, value := range []any{model.ExprNode{}, model.CompactStatement{}, model.ActualOperand{}} {
		typeOf := reflect.TypeOf(value)
		for i := range typeOf.NumField() {
			field := typeOf.Field(i)
			if field.Type.Kind() == reflect.Pointer || field.Type.Kind() == reflect.Interface ||
				field.Type.Kind() == reflect.Func {
				t.Errorf("%s.%s retains %s", typeOf.Name(), field.Name, field.Type)
			}
		}
	}
}

func TestBuiltinContractsContainMetadataOnly(t *testing.T) {
	typeOf := reflect.TypeOf(contracts.BuiltinSpec{})
	for i := range typeOf.NumField() {
		field := typeOf.Field(i)
		if field.Type.Kind() == reflect.Func || field.Type.Kind() == reflect.Interface {
			t.Errorf("BuiltinSpec.%s embeds executable semantics through %s", field.Name, field.Type)
		}
	}
}
