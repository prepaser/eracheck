package expr

import "testing"

func TestConditionalArgumentEvaluation(t *testing.T) {
	for _, test := range []struct {
		name           string
		index, count   int
		present, known bool
		want           ArgumentEvaluation
	}{
		{"MAP_GETKEYS", 1, 2, false, true, ArgumentSkipped},
		{"MAP_GETKEYS", 1, 2, true, true, ArgumentMustEvaluate},
		{"MAP_GETKEYS", 1, 2, false, false, ArgumentMayEvaluate},
		{"MAP_GETKEYS", 1, 3, true, true, ArgumentSkipped},
		{"GETMETH", 1, 2, true, true, ArgumentSkipped},
		{"GETMETH", 2, 3, false, true, ArgumentSkipped},
		{"GETMETH", 1, 2, false, true, ArgumentMustEvaluate},
		{"XML_GET", 1, 2, false, true, ArgumentSkipped},
		{"XML_GET", 1, 2, false, false, ArgumentMayEvaluate},
		{"XML_REPLACE", 2, 3, false, true, ArgumentMustEvaluate},
		{"GDRAWG", 2, 10, false, true, ArgumentSkipped},
	} {
		t.Run(test.name, func(t *testing.T) {
			context := ArgumentEvaluationContext{
				Eager:           1,
				ValueAt:         func(int) (Value, bool) { return String("target"), true },
				ResourcePresent: func(string, Value) (bool, bool) { return test.present, test.known },
				FunctionPresent: func(string) (bool, bool) { return test.present, test.known },
			}
			if got := BuiltinArgumentEvaluation(test.name, test.index, test.count, context); got != test.want {
				t.Fatalf("evaluation = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDataTableSetStopsAfterMissingTable(t *testing.T) {
	context := ArgumentEvaluationContext{
		Eager: 1,
		ValueAt: func(index int) (Value, bool) {
			if index == 0 {
				return String("missing"), true
			}
			return Constant(1), true
		},
		ResourcePresent: func(string, Value) (bool, bool) { return false, true },
	}
	if got := BuiltinArgumentEvaluation("DT_CELL_SET", 0, 5, context); got != ArgumentMustEvaluate {
		t.Fatalf("table key evaluation = %v, want required", got)
	}
	for _, index := range []int{1, 2, 3, 4} {
		if got := BuiltinArgumentEvaluation("DT_CELL_SET", index, 5, context); got != ArgumentSkipped {
			t.Fatalf("missing table argument %d evaluation = %v, want skipped", index, got)
		}
	}
}

func TestIdentifierOnlyBuiltinArguments(t *testing.T) {
	for _, test := range []struct {
		label string
		name  string
		index int
		count int
		mode  int
		want  bool
	}{
		{"REPLACE mode 1", "REPLACE", 2, 4, 1, true},
		{"REPLACE mode 0", "REPLACE", 2, 4, 0, false},
		{"REGEXPMATCH output count", "REGEXPMATCH", 2, 4, 0, false},
		{"REGEXPMATCH output values", "REGEXPMATCH", 3, 4, 0, true},
		{"ENUM output", "ENUMFUNCWITH", 1, 2, 0, true},
		{"ENUMFILES output", "ENUMFILES", 3, 4, 0, true},
		{"DT_COLUMN_NAMES output", "DT_COLUMN_NAMES", 1, 2, 0, true},
		{"ordinary argument", "OTHER", 1, 2, 0, false},
	} {
		t.Run(test.label, func(t *testing.T) {
			c := ArgumentEvaluationContext{ValueAt: func(index int) (Value, bool) {
				if index == 3 {
					return Constant(test.mode), true
				}
				return Unknown(), false
			}}
			if got := BuiltinArgumentIdentifierOnly(test.name, test.index, test.count, c); got != test.want {
				t.Fatalf("identifier-only = %v, want %v", got, test.want)
			}
		})
	}
}

func TestXMLGetOutputEvaluationRequiresNodeSetPathAndIntegerOutput(t *testing.T) {
	context := ArgumentEvaluationContext{
		Eager: 1,
		ValueAt: func(index int) (Value, bool) {
			if index == 0 {
				return String("<root/>"), true
			}
			if index == 1 {
				return String("/missing"), true
			}
			return Unknown(), false
		},
		KindAt:          func(int) (ValueKind, bool) { return IntegerValue, true },
		ResourcePresent: func(string, Value) (bool, bool) { return true, true },
	}
	if got := BuiltinArgumentEvaluation("XML_GET", 2, 4, context); got != ArgumentMustEvaluate {
		t.Fatalf("integer output evaluation = %v", got)
	}
	context.KindAt = func(int) (ValueKind, bool) { return StringValue, true }
	if got := BuiltinArgumentEvaluation("XML_GET", 2, 4, context); got != ArgumentSkipped {
		t.Fatalf("reference output selector evaluation = %v", got)
	}
	if got := BuiltinArgumentEvaluation("XML_GET", 3, 4, context); got != ArgumentMustEvaluate {
		t.Fatalf("output style evaluation = %v", got)
	}
	context.ResourcePresent = func(string, Value) (bool, bool) { return false, false }
	if got := BuiltinArgumentEvaluation("XML_GET", 3, 4, context); got != ArgumentMayEvaluate {
		t.Fatalf("unknown XML was treated as absent: %v", got)
	}
	context.ResourcePresent = func(string, Value) (bool, bool) { return false, true }
	if got := BuiltinArgumentEvaluation("XML_GET", 3, 4, context); got != ArgumentSkipped {
		t.Fatalf("missing XML evaluated output style: %v", got)
	}
}

func TestCBGButtonArgumentEvaluationTracksRangeGatesAndTooltip(t *testing.T) {
	tests := []struct {
		name   string
		values []Value
		want   []ArgumentEvaluation
	}{
		{
			name:   "valid tooltip",
			values: []Value{Constant(0), String("a"), String("b"), Constant(0), Constant(0), Constant(1), String("tip")},
			want:   []ArgumentEvaluation{ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate},
		},
		{
			name:   "invalid button",
			values: []Value{Constant(-1), String("a"), String("b"), Constant(0), Constant(0), Constant(1), String("tip")},
			want:   []ArgumentEvaluation{ArgumentMustEvaluate, ArgumentSkipped, ArgumentSkipped, ArgumentSkipped, ArgumentSkipped, ArgumentSkipped, ArgumentSkipped},
		},
		{
			name:   "invalid x",
			values: []Value{Constant(0), String("a"), String("b"), Constant(1 << 32), Constant(0), Constant(1), String("tip")},
			want:   []ArgumentEvaluation{ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentSkipped, ArgumentSkipped, ArgumentSkipped},
		},
		{
			name:   "unknown x",
			values: []Value{Constant(0), String("a"), String("b"), Unknown(), Constant(0), Constant(1), String("tip")},
			want:   []ArgumentEvaluation{ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMustEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate},
		},
		{
			name:   "partially valid button",
			values: []Value{Interval(-1, 1), String("a"), String("b"), Constant(0), Constant(0), Constant(1), String("tip")},
			want:   []ArgumentEvaluation{ArgumentMustEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate, ArgumentMayEvaluate},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for index, want := range test.want {
				got := BuiltinArgumentEvaluation("CBGSETBUTTONSPRITE", index, len(test.values), ArgumentEvaluationContext{
					ValueAt: func(at int) (Value, bool) { return test.values[at], true },
				})
				if got != want {
					t.Fatalf("argument %d evaluation = %v, want %v", index, got, want)
				}
			}
		})
	}
}
