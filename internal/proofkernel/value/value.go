package value

type ValueKind uint8

type Kind = ValueKind

const (
	UnknownValue ValueKind = iota
	IntegerValue
	StringValue
)

const (
	UnknownKind = UnknownValue
	Integer     = IntegerValue
	StringKind  = StringValue
)

type Value struct {
	Kind ValueKind
	Min  int
	Max  int
	Text string
}

func Unknown() Value { return Value{} }

func Constant(value int) Value { return Value{Kind: Integer, Min: value, Max: value} }

func Interval(minimum, maximum int) Value {
	return Value{Kind: Integer, Min: minimum, Max: maximum}
}

func String(value string) Value { return Value{Kind: StringKind, Text: value} }

func (v Value) Known() bool    { return v.Kind == IntegerValue }
func (v Value) Constant() bool { return v.Known() && v.Min == v.Max }
func (v Value) Tracked() bool  { return v.Kind != UnknownValue }
