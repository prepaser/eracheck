package value

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"sort"
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type valueKind uint8

const (
	unknownValue valueKind = iota
	IntervalValue
	StringValue
)

const MaxTrackedStringBytes = pkvalue.MaxTrackedStringBytes

type Value struct {
	Kind         valueKind              `json:"-"`
	Proof        abstractProofKind      `json:"-"`
	Min, Max     int                    `json:"-"`
	Text         string                 `json:"-"`
	Expression   flowir.ExprRef         `json:"-"`
	Dependencies string                 `json:"-"`
	Metadata     *AbstractValueMetadata `json:"-"`
}

type AbstractValueMetadata struct {
	Facts      Env                                             `json:"-"`
	Parent     Env                                             `json:"-"`
	Shared     Env                                             `json:"-"`
	Referenced map[string]bool                                 `json:"-"`
	ExistVar   *proofsource.ExistVarCapability                 `json:"-"`
	GameBase   *proofsource.GameBaseDefaultCharacterCapability `json:"-"`
}

type Env map[string]Value

const (
	AbstractArrayPrefix            = storage.ArrayPrefix
	AbstractDisabledPrefix         = "$DISABLED:"
	AbstractFunctionPrefix         = "$FUNC:"
	AbstractUserFunctionPrefix     = "$USERFUNC:"
	AbstractProfilePrefix          = "$PROFILE:"
	AbstractSPCharacters           = AbstractProfilePrefix + "SP_CHARACTERS"
	AbstractExistVarPrefix         = "$EXISTVAR:"
	AbstractEmueraEMProfileFact    = AbstractProfilePrefix + "EMUERA-EM"
	AbstractEmuera1824ProfileFact  = AbstractProfilePrefix + "EMUERA-1824"
	AbstractWinAPIDrawingModeFact  = AbstractProfilePrefix + "DRAWING_MODE:WINAPI"
	AbstractIgnoreTripleSymbolFact = "$RUNTIME:SYSTEM_IGNORE_TRIPLE_SYMBOL"
)

const AbstractFactsKey = "$FACTS"

func abstractFactsValue(facts, parent Env) Value {
	return Value{Min: 1, Metadata: &AbstractValueMetadata{Facts: facts, Parent: parent}}
}

func WithAbstractFacts(values, facts Env) Env {
	if len(facts) == 0 {
		return values
	}
	if values == nil {
		values = Env{}
	}
	values[AbstractFactsKey] = abstractFactsValue(facts, nil)
	return values
}

// shared and referenced must remain immutable while the state is in use.
func WithReferencedAbstractFacts(values, facts, shared Env, referenced map[string]bool) Env {
	if values == nil {
		values = Env{}
	}
	values[AbstractFactsKey] = Value{Min: 1, Metadata: &AbstractValueMetadata{Facts: facts, Shared: shared, Referenced: referenced}}
	return values
}

func AbstractFacts(values Env) Env {
	holder, ok := values[AbstractFactsKey]
	if !ok || holder.Metadata == nil {
		return nil
	}
	metadata := holder.Metadata
	if metadata.Shared == nil {
		return metadata.Facts
	}
	facts := CloneEnv(metadata.Facts)
	for name, value := range metadata.Shared {
		if _, exists := facts[name]; !exists && ReferencedFact(metadata.Referenced, name) {
			facts[name] = value
		}
	}
	return facts
}

func AbstractLookup(values Env, name string) (Value, bool) {
	if value, ok := values[name]; ok {
		return value, true
	}
	return AbstractMetadataLookup(values[AbstractFactsKey].Metadata, name)
}

func AbstractMetadataLookup(metadata *AbstractValueMetadata, name string) (Value, bool) {
	if metadata == nil {
		return Value{}, false
	}
	if value, ok := metadata.Facts[name]; ok {
		return value, true
	}
	if metadata.Shared != nil && ReferencedFact(metadata.Referenced, name) {
		if value, ok := metadata.Shared[name]; ok {
			return value, true
		}
	}
	if metadata.Parent != nil {
		return AbstractLookup(metadata.Parent, name)
	}
	return Value{}, false
}

func ReferencedFactPrefixes() [6]string {
	return [6]string{AbstractFunctionPrefix, "$PUREFUNC:", "$SUMMARY:", SummaryMetadataPrefix, AbstractDisabledPrefix, AbstractUserFunctionPrefix}
}

func ReferencedProfileFacts() [5]string {
	return [5]string{AbstractSPCharacters, AbstractEmueraEMProfileFact, AbstractEmuera1824ProfileFact, AbstractWinAPIDrawingModeFact, AbstractIgnoreTripleSymbolFact}
}

func ReferencedFact(referenced map[string]bool, name string) bool {
	for _, profile := range ReferencedProfileFacts() {
		if name == profile {
			return true
		}
	}
	if name == "GAMEBASE_DEFAULTCHARA" || strings.HasPrefix(name, AbstractExistVarPrefix) {
		_, ok := referenced[name]
		return ok
	}
	for _, prefix := range ReferencedFactPrefixes() {
		if suffix, ok := strings.CutPrefix(name, prefix); ok {
			if strings.HasPrefix(suffix, "$") {
				return false
			}
			_, ok = referenced[suffix]
			return ok
		}
	}
	return false
}

type abstractProofKind uint8

const (
	AbstractUnknownProof abstractProofKind = iota
	abstractLiteralProof
	AbstractRangeProof
	AbstractSymbolProof
	AbstractCallProof
	AbstractJoinProof
)

func Unknown() Value { return Value{} }
func Constant(value int) Value {
	return Value{Kind: IntervalValue, Min: value, Max: value, Proof: abstractLiteralProof}
}
func Interval(min, max int) Value {
	if min > max {
		return Unknown()
	}
	if min == max {
		return Constant(min)
	}
	return Value{Kind: IntervalValue, Min: min, Max: max, Proof: AbstractRangeProof}
}
func StringConstant(value string) Value {
	return Value{Kind: StringValue, Text: value, Proof: abstractLiteralProof}
}
func (v Value) Known() bool      { return v.Kind == IntervalValue }
func (v Value) IsConstant() bool { return v.Known() && v.Min == v.Max }
func (v Value) Tracked() bool    { return v.Kind != unknownValue }
func JoinValue(left, right Value) Value {
	if left.Kind == StringValue || right.Kind == StringValue {
		if left.Kind == StringValue && right.Kind == StringValue && left.Text == right.Text {
			left.Proof = AbstractJoinProof
			left.Dependencies = MergeDependencies(left.Dependencies, right.Dependencies)
			return left
		}
		return Unknown()
	}
	if !left.Known() || !right.Known() {
		return Unknown()
	}
	if left.Min > right.Min {
		left.Min = right.Min
	}
	if left.Max < right.Max {
		left.Max = right.Max
	}
	left.Proof = AbstractJoinProof
	left.Dependencies = MergeDependencies(left.Dependencies, right.Dependencies)
	return left
}

func MergeDependencies(groups ...string) string {
	switch len(groups) {
	case 0:
		return ""
	case 1:
		return groups[0]
	case 2:
		left, right := groups[0], groups[1]
		switch {
		case left == "":
			return right
		case right == "", left == right:
			return left
		case !strings.ContainsRune(left, '\x1f') && !strings.ContainsRune(right, '\x1f'):
			if right < left {
				left, right = right, left
			}
			return left + "\x1f" + right
		}
		if sortedDependencies(left) && sortedDependencies(right) {
			return mergeSortedDependencies(left, right)
		}
	}
	set := map[string]bool{}
	for _, group := range groups {
		for _, name := range strings.Split(group, "\x1f") {
			if name != "" {
				set[name] = true
			}
		}
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, "\x1f")
}

func sortedDependencies(group string) bool {
	previous := ""
	for group != "" {
		name, rest, _ := strings.Cut(group, "\x1f")
		if name == "" || name <= previous || strings.HasSuffix(group, "\x1f") {
			return false
		}
		previous, group = name, rest
	}
	return true
}

func mergeSortedDependencies(left, right string) string {
	var out strings.Builder
	out.Grow(len(left) + len(right) + 1)
	appendName := func(name string) {
		if out.Len() != 0 {
			out.WriteByte('\x1f')
		}
		out.WriteString(name)
	}
	for left != "" && right != "" {
		ln, lr, _ := strings.Cut(left, "\x1f")
		rn, rr, _ := strings.Cut(right, "\x1f")
		switch {
		case ln < rn:
			appendName(ln)
			left = lr
		case rn < ln:
			appendName(rn)
			right = rr
		default:
			appendName(ln)
			left, right = lr, rr
		}
	}
	if left != "" {
		appendName(left)
	} else if right != "" {
		appendName(right)
	}
	return out.String()
}

func WithAbstractDependency(value Value, proof abstractProofKind, names ...string) Value {
	if !value.Tracked() {
		return value
	}
	var dependencies string
	switch len(names) {
	case 0:
		dependencies = value.Dependencies
	case 1:
		dependencies = MergeDependencies(names[0], value.Dependencies)
	case 2:
		dependencies = MergeDependencies(names[0], names[1], value.Dependencies)
	default:
		names = append(names, value.Dependencies)
		dependencies = MergeDependencies(names...)
	}
	if dependencies == "" {
		return value
	}
	value.Proof = proof
	value.Dependencies = dependencies
	return value
}

func AbstractProofFacts(value Value) []string {
	if !value.Tracked() {
		return nil
	}
	facts := []string{}
	switch value.Kind {
	case IntervalValue:
		if value.IsConstant() {
			facts = append(facts, "abstract value is exactly "+strconv.Itoa(value.Min))
		} else {
			facts = append(facts, "abstract value is in "+strconv.Itoa(value.Min)+".."+strconv.Itoa(value.Max))
		}
	case StringValue:
		facts = append(facts, "abstract string value is constant")
	}
	if value.Dependencies != "" {
		facts = append(facts, "depends on "+strings.Join(strings.Split(value.Dependencies, "\x1f"), ", "))
	}
	return facts
}
func CloneEnv(source Env) Env {
	out := make(Env, len(source))
	for name, value := range source {
		out[name] = value
	}
	return out
}

// joinEnvChanges returns false only when the join is known to retain left.
func JoinEnvChanges(left, right Env) bool {
	leftFacts, hasLeftFacts := left[AbstractFactsKey]
	if hasLeftFacts {
		rightFacts := right[AbstractFactsKey]
		if leftFacts.Metadata == nil || leftFacts.Metadata != rightFacts.Metadata {
			return true
		}
		leftFacts.Min = min(leftFacts.Min, rightFacts.Min)
		if leftFacts != left[AbstractFactsKey] {
			return true
		}
	}
	for name, leftValue := range left {
		if name == AbstractFactsKey {
			continue
		}
		rightValue, ok := right[name]
		if !ok || joinValueChanges(leftValue, rightValue) {
			return true
		}
	}
	return false
}

func joinValueChanges(left, right Value) bool {
	if left.Kind == StringValue || right.Kind == StringValue {
		return left.Kind != StringValue || right.Kind != StringValue || left.Text != right.Text ||
			left.Proof != AbstractJoinProof || right.Dependencies != "" && right.Dependencies != left.Dependencies
	}
	if !left.Known() || !right.Known() {
		return true
	}
	return min(left.Min, right.Min) != left.Min || max(left.Max, right.Max) != left.Max ||
		left.Proof != AbstractJoinProof || right.Dependencies != "" && right.Dependencies != left.Dependencies
}

func JoinEnv(left, right Env) Env {
	out := make(Env, min(len(left), len(right)))
	leftFacts, rightFacts := left[AbstractFactsKey], right[AbstractFactsKey]
	if leftFacts.Metadata != nil && leftFacts.Metadata == rightFacts.Metadata {
		leftFacts.Min = min(leftFacts.Min, rightFacts.Min)
		out[AbstractFactsKey] = leftFacts
	}
	if len(left) <= len(right) {
		for name, leftValue := range left {
			joinEnvValue(out, name, leftValue, right)
		}
		return out
	}
	for name, rightValue := range right {
		if name == AbstractFactsKey {
			continue
		}
		if leftValue, ok := left[name]; ok {
			if value := JoinValue(leftValue, rightValue); value.Tracked() {
				out[name] = value
			}
		}
	}
	return out
}

func joinEnvValue(
	out Env,
	name string,
	leftValue Value,
	right Env,
) {
	if name == AbstractFactsKey {
		return
	}
	if rightValue, ok := right[name]; ok {
		if value := JoinValue(leftValue, rightValue); value.Tracked() {
			out[name] = value
		}
	}
}
func EqualEnv(left, right Env) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		other, ok := right[name]
		if !ok || other != value {
			return false
		}
	}
	return true
}

func WidenEnv(previous, candidate Env) Env {
	for name, next := range candidate {
		current, ok := previous[name]
		if !ok {
			continue
		}
		candidate[name] = WidenAbstractValue(current, next)
	}
	return candidate
}

func WidenAbstractValue(previous, next Value) Value {
	if previous.Kind != IntervalValue || next.Kind != IntervalValue {
		return next
	}
	if next.Min < previous.Min {
		next.Min = flowir.IntMin()
	}
	if next.Max > previous.Max {
		next.Max = flowir.IntMax()
	}
	return next
}
