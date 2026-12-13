package check

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func Key(value string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
}

func omittedArguments(arguments []string) bool {
	for _, argument := range arguments {
		if model.TrimSyntaxSpace(argument, model.DefaultSyntaxPolicy()) == "" {
			return true
		}
	}
	return false
}

func semanticRank(dimensions []int) int {
	if len(dimensions) == 0 {
		return 1
	}
	return len(dimensions)
}

func semanticStringLiteral(source string) (string, bool) {
	return expr.StringLiteral(source)
}

func functionSignature(header model.FunctionHeader) model.FunctionSignature {
	signature := model.FunctionSignature{}
	for _, parameter := range header.Parameters {
		signature.Names = append(signature.Names, parameter.Name)
		signature.Dimensions = append(signature.Dimensions, append([]int(nil), parameter.Dimensions...))
		signature.Strings = append(signature.Strings, parameter.String)
		signature.TypeKnown = append(signature.TypeKnown, parameter.TypeKnown)
		signature.Refs = append(signature.Refs, parameter.Ref)
		signature.Optional = append(signature.Optional, parameter.Optional)
		signature.BindingUnknown = append(signature.BindingUnknown, parameter.BindingUnknown)
	}
	return signature
}

func runtimeSystemVariableAvailable(name, engine string) (bool, bool) {
	spec, known := contracts.SystemVariable(name)
	if !known {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "emuera-em":
		return spec.EmueraEM, true
	case "emuera-1824":
		return spec.Emuera1824, true
	default:
		return spec.EmueraEM && spec.Emuera1824, true
	}
}

type LookupStatus uint8

const (
	LookupAbsent LookupStatus = iota
	LookupKnown
	LookupUnknown
)

type NamePolicy = symbols.Policy

type Scope struct {
	Function        string
	Known           bool
	SourcesComplete bool
	UncertainLine   bool
}

type Host interface {
	Argument(scope, source string) model.Argument
	Integer(scope, source string) (int, bool)
	ConstantString(scope, source string) (string, bool)
	Variable(scope, name string) VariableInfo
	Function(name string) (model.FunctionSymbol, bool)
}

type VariableInfo struct {
	Conditional bool
	Declaration model.ValueDeclaration
	Status      LookupStatus
	Global      bool
	Count       int
}

type Report struct {
	Candidates     []model.DiagnosticCandidate
	RuntimeChecks  []model.RuntimeDiagnostic
	RuntimeEffects []model.RuntimeEffect
	Handled        bool
}

type checkerResult struct{ Report }

type Checker struct {
	source          SourceContext
	host            Host
	config          model.Config
	loader          model.LoaderFacts
	names           NamePolicy
	scope           Scope
	result          checkerResult
	validationPhase contracts.ValidationPhase
	function        string
	sourcesComplete bool
	expressions     model.ExprStore
}

func New(host Host, config model.Config, policy NamePolicy, loader model.LoaderFacts, scope Scope) *Checker {
	return &Checker{
		host: host, config: config, loader: loader, names: policy, scope: scope,
		function:        scope.Function,
		sourcesComplete: scope.SourcesComplete,
		expressions:     model.NewExprStore(),
	}
}

func (c *Checker) builtinSpec(name string) (contracts.BuiltinSpec, bool) {
	if c.source != nil {
		return c.source.Builtin(name)
	}
	if !c.names.FunctionKnown() || c.userFunctionMayBind(name) {
		return contracts.BuiltinSpec{}, false
	}
	key := c.names.Function(name)
	spec, ok := contracts.BuiltinView(key)
	if !ok || spec.Name != key || !contracts.BuiltinSemanticsAvailable(spec, c.config.Engine) {
		return contracts.BuiltinSpec{}, false
	}
	return spec, true
}

func (c *Checker) resolveIntegerCall(name string, values []int) (int, bool) {
	spec, ok := c.builtinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable {
		return 0, false
	}
	return expr.Call(spec.Name, values)
}

func (c *Checker) allowOmittedArguments() bool {
	return c.loader.AllowOmittedArguments || c.loader.Runtime.Loaded && !c.loader.Runtime.AllowOmittedArguments.Known()
}

func (c *Checker) autoConvertArguments() bool {
	return c.loader.AutoConvertArguments || c.loader.Runtime.Loaded && !c.loader.Runtime.AutoConvertArguments.Known()
}

func (c *Checker) constantStringExpressionForFunction(function, source string) (string, bool) {
	if c.host == nil {
		return "", false
	}
	return c.host.ConstantString(function, source)
}

func (c *Checker) formalStringIndexDeclaration(function, name string) (model.ValueDeclaration, bool) {
	if c.host == nil {
		return model.ValueDeclaration{}, false
	}
	value := c.host.Variable(function, name)
	return value.Declaration, value.Status == LookupKnown
}

func systemCompiletimeConstant(spec contracts.SystemVariableSpec) bool {
	switch spec.Name {
	case "RAND", "CHARANUM", "LASTLOAD_TEXT", "LASTLOAD_VERSION", "LASTLOAD_NO", "LINECOUNT", "ISTIMEOUT":
		return false
	default:
		return spec.Constant
	}
}

func semanticArraySuffix(store *model.ExprStore, node model.ExprNode, constants map[string]int) (string, bool) {
	var suffix strings.Builder
	for _, id := range store.Args(node) {
		child, ok := store.Node(id)
		if !ok {
			return "", false
		}
		value := 0
		switch child.Kind {
		case model.ExprInteger:
			value = child.Integer()
		case model.ExprName:
			var exists bool
			value, exists = constants[Key(store.Symbol(child.Symbol()))]
			if !exists {
				return "", false
			}
		default:
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value))
	}
	return suffix.String(), true
}

func runtimeEffectStatus(candidates []model.DiagnosticCandidate) model.RuntimeEffectStatus {
	if len(candidates) != 0 {
		return model.RuntimeEffectRejected
	}
	return model.RuntimeEffectCertified
}

func (c *Checker) recordRuntimeEffect(statement model.StatementID, site uint32, family model.RuntimeEffectFamily, operation model.RuntimeEffectOperation, status model.RuntimeEffectStatus, target model.ActualOperand) {
	if c.scope.UncertainLine && status == model.RuntimeEffectCertified {
		status = model.RuntimeEffectUnknown
	}
	if status == model.RuntimeEffectCertified && family != model.RuntimeEffectNamedVariable && family != model.RuntimeEffectCharacter {
		return
	}
	c.result.RuntimeEffects = append(c.result.RuntimeEffects, model.RuntimeEffect{Statement: statement, Site: site, Family: family, Operation: operation, Status: status, Target: target})
}

func statementFormTarget(reader model.IRReader, statement model.StatementRecord) (model.FormTargetRecord, bool) {
	detail, ok := reader.StatementDetail(statement.Detail)
	if !ok {
		return model.FormTargetRecord{}, false
	}
	return reader.FormTarget(detail.FormTarget)
}

func firstFieldEqual(source, want string) bool {
	trimmed := model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if index := strings.IndexFunc(trimmed, model.IsSyntaxSpace); index >= 0 {
		trimmed = trimmed[:index]
	}
	return strings.EqualFold(trimmed, want)
}

func validCaseIS(source string) bool {
	tail := model.TrimSyntaxSpace(source[2:], model.DefaultSyntaxPolicy())
	for _, operator := range []string{"==", "!=", "<>", "<=", ">=", "<<", ">>", "&&", "||", "+", "-", "*", "/", "%", "&", "|", "^", "<", ">", "="} {
		if strings.HasPrefix(tail, operator) {
			return model.TrimSyntaxSpace(tail[len(operator):], model.DefaultSyntaxPolicy()) != ""
		}
	}
	return false
}

func (c *Checker) Result() Report { return c.result.Report }

func (c *Checker) argument(source string) model.Argument {
	if c.host == nil {
		return model.Argument{Source: source}
	}
	return c.host.Argument(c.function, source)
}

type localTypeBinding struct {
	string, known, constant bool
}

func (c *Checker) variableValueType(name string) (bool, bool) {
	if c.source != nil {
		return c.source.VariableType(name)
	}
	if c.host == nil {
		return false, false
	}
	value := c.host.Variable(c.function, name)
	if value.Status != LookupKnown {
		return false, false
	}
	return value.Declaration.String, true
}

func splitQualifiedLocal(name string) (string, string, bool) {
	base, owner, ok := strings.Cut(strings.TrimSpace(name), "@")
	return base, owner, ok && base != "" && owner != "" && !strings.Contains(owner, "@")
}

func semanticOperandSources(source model.SourceFile, record model.StatementRecord, fallback string) []string {
	if detail, ok := source.IR.StatementDetail(record.Detail); ok {
		operands := source.IR.Operands(detail.Operands)
		if len(operands) != 0 {
			out := make([]string, len(operands))
			for i, operand := range operands {
				out[i] = source.IR.Text(operand.Text)
			}
			return out
		}
	}
	var out []string
	cursor := model.NewTopLevelCursor(fallback)
	for {
		value, _, _, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
	}
}

func (c *Checker) integer(source string) (int, bool) {
	if c.host == nil {
		return 0, false
	}
	return c.host.Integer(c.function, source)
}

func (c *Checker) unknownConditionalVariable(name string) bool {
	return c.host != nil && c.host.Variable(c.function, name).Conditional
}

func (c *Checker) referenceSourceDeclaration(name string) (model.ValueDeclaration, bool) {
	if c.host != nil {
		if value := c.host.Variable(c.function, name); value.Status == LookupKnown {
			return value.Declaration, true
		}
	}
	return c.generatedSystemDeclaration(name)
}

func (c *Checker) generatedSystemDeclaration(name string) (model.ValueDeclaration, bool) {
	if c.unknownConditionalVariable(name) {
		return model.ValueDeclaration{}, false
	}
	declaration, storage, known := contracts.SystemVariableDeclaration(c.names.Variable(name))
	if !known || storage == contracts.VariableCharacter || storage == contracts.VariableEngine {
		return model.ValueDeclaration{}, false
	}
	return declaration, true
}

func (c *Checker) generatedReferenceReason(name string) string {
	if c.unknownConditionalVariable(name) {
		return ""
	}
	_, storage, known := contracts.SystemVariableDeclaration(c.names.Variable(name))
	if !known {
		return ""
	}
	switch storage {
	case contracts.VariableCharacter:
		return "cannot reference a character variable"
	case contracts.VariableEngine:
		return "cannot reference a pseudo variable"
	default:
		return ""
	}
}

func (c *Checker) argumentDeclaration(argument model.Argument) (model.ValueDeclaration, bool) {
	if c.unknownConditionalVariable(argument.Actual.Name) {
		return model.ValueDeclaration{}, false
	}
	if argument.Declared {
		return argument.Declaration, true
	}
	if c.host == nil {
		return model.ValueDeclaration{}, false
	}
	value := c.host.Variable(c.function, argument.Actual.Name)
	return value.Declaration, value.Status == LookupKnown
}

func (c *Checker) variable(name string) (model.VariableSymbol, bool) {
	if c.source != nil {
		return c.source.Variable(name)
	}
	value := c.host.Variable(c.function, name)
	if value.Status != LookupKnown {
		return model.VariableSymbol{}, false
	}
	declaration := value.Declaration
	return model.VariableSymbol{Name: name, Function: c.function, TypeKnown: true, String: declaration.String,
		Character: declaration.Character, Constant: declaration.Constant, Ref: declaration.Ref,
		Dimensions: append([]int(nil), declaration.Dimensions...), UnknownArray: declaration.UnknownArray}, true
}

func (c *Checker) userFunctionMayBind(name string) bool {
	if !c.names.FunctionKnown() {
		return true
	}
	if c.host == nil {
		return false
	}
	if binding, ok := c.host.(interface{ MethodMayBind(string) bool }); ok {
		return binding.MethodMayBind(name)
	}
	function, ok := c.host.Function(name)
	return ok && (function.Expression || !function.Definite || function.Ambiguous || function.Duplicate || !c.sourcesComplete)
}

func (c *Checker) customBuiltin(name string) bool { return c.config.Builtins[c.names.Function(name)] }
