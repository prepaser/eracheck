package eval

import (
	"testing"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type stringProfileReader struct{ facts flowvalue.Env }

func (r stringProfileReader) LookupFact(fact flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := r.facts[fact.Name]
	return value, ok
}

func (stringProfileReader) RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool) {}

func TestAbstractStringBuiltinsRespectEngineCultureProfile(t *testing.T) {
	profiles := []struct {
		name  string
		facts flowvalue.Env
		upper flowvalue.Value
		find  flowvalue.Value
		findU flowvalue.Value
		tostr flowvalue.Value
	}{
		{"common", nil, flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.StringConstant("12")},
		{"1824", flowvalue.Env{flowvalue.AbstractEmuera1824ProfileFact: flowvalue.Constant(1)}, flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.Unknown(), flowvalue.StringConstant("12")},
		{"EM", flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}, flowvalue.StringConstant("I"), flowvalue.Constant(-1), flowvalue.Constant(-1), flowvalue.StringConstant("12")},
	}
	for _, profile := range profiles {
		reader := stringProfileReader{facts: profile.facts}
		if got := evalAbstractStringBuiltin("TOUPPER", []flowvalue.Value{flowvalue.StringConstant("i")}, reader); got != profile.upper {
			t.Errorf("%s TOUPPER = %#v, want %#v", profile.name, got, profile.upper)
		}
		if got := evalAbstractStringBuiltin("STRFIND", []flowvalue.Value{flowvalue.StringConstant("i"), flowvalue.StringConstant("I")}, reader); got != profile.find {
			t.Errorf("%s STRFIND = %#v, want %#v", profile.name, got, profile.find)
		}
		if got := evalAbstractStringBuiltin("STRFINDU", []flowvalue.Value{flowvalue.StringConstant("i"), flowvalue.StringConstant("I")}, reader); got != profile.findU {
			t.Errorf("%s STRFINDU = %#v, want %#v", profile.name, got, profile.findU)
		}
		if got := evalAbstractConversionBuiltin("TOSTR", []flowvalue.Value{flowvalue.Constant(-12)}, reader); got != func() flowvalue.Value {
			if profile.name == "EM" {
				return flowvalue.StringConstant("-12")
			}
			return flowvalue.Unknown()
		}() {
			t.Errorf("%s negative TOSTR = %#v", profile.name, got)
		}
		if got := evalAbstractConversionBuiltin("TOSTR", []flowvalue.Value{flowvalue.Constant(12)}, reader); got != profile.tostr {
			t.Errorf("%s TOSTR = %#v, want %#v", profile.name, got, profile.tostr)
		}
	}
}

func TestAbstractStringBuiltinsKeepEncodingIndependentSubsets(t *testing.T) {
	reader := stringProfileReader{}
	if got := evalAbstractStringBuiltin("STRLENS", []flowvalue.Value{flowvalue.StringConstant("abc")}, reader); got != flowvalue.Constant(3) {
		t.Fatalf("STRLENS = %#v", got)
	}
	if got := evalAbstractStringBuiltin("SUBSTRINGU", []flowvalue.Value{flowvalue.StringConstant("a界"), flowvalue.Constant(1), flowvalue.Constant(1)}, reader); got != flowvalue.StringConstant("界") {
		t.Fatalf("SUBSTRINGU = %#v", got)
	}
	em := stringProfileReader{facts: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}}
	if got := evalAbstractStringBuiltin("STRFINDU", []flowvalue.Value{flowvalue.StringConstant("a😀é"), flowvalue.StringConstant("é")}, em); got != flowvalue.Constant(3) {
		t.Fatalf("EM ordinal UTF-16 search = %#v", got)
	}
}

func TestAbstractStrFindClampsNegativeStart(t *testing.T) {
	reader := stringProfileReader{facts: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}}
	if got := evalAbstractStringBuiltin("STRFIND", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("a"), flowvalue.Constant(-1)}, reader); got != flowvalue.Constant(0) {
		t.Fatalf("STRFIND negative start = %#v, want 0", got)
	}
	if got := evalAbstractStringBuiltin("STRFINDU", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("a"), flowvalue.Constant(-1)}, reader); got != flowvalue.Constant(-1) {
		t.Fatalf("STRFINDU negative start = %#v, want -1", got)
	}
}
