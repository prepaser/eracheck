package claims

import (
	"math/bits"
	"slices"
	"strconv"
	"strings"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type dataTableSchemaKind uint8

const (
	dataTableSchemaUnreachable dataTableSchemaKind = iota
	dataTableSchemaUnknown
	dataTableSchemaMissing
	dataTableSchemaPresent
)

type dataTableSchema struct {
	kind             dataTableSchemaKind
	minimum          int
	names            []uint64
	uncertainNames   bool
	uncertainASCII   bool
	automaticNames   bool
	automaticCeiling int
	automaticSites   []uint64
}

type dataTableSchemaOperation struct {
	name, key, column string
	site              int
	valid             bool
	preserves         bool
}

type dataTableSchemaTrie struct {
	left, right *dataTableSchemaTrie
	schema      dataTableSchema
}

type schemaKeyResult struct {
	value string
	known bool
}

type DataTableColumnOutputVerifier struct {
	keyFacts            map[string]map[int]schemaKeyResult
	certificate         CFGCertificate
	owner               string
	sourceIdentity      string
	sourceNodes         []graph.Node
	statements          []uint64
	catalog             *proofsource.DeclarationCatalog
	compiled            *graph.CompiledCFG
	operations          []dataTableSchemaOperation
	columns             map[string]int
	columnNames         []string
	created             map[string]bool
	keyIDs              map[string]int
	states              []*dataTableSchemaTrie
	variableSizes       VariableSizeCatalog
	referenceParameters map[string]bool
	eventHeader         *proofsource.Header
}

func NewDataTableColumnOutputVerifier(certificate CFGCertificate, owner string, variableSizes ...VariableSizeCatalog) *DataTableColumnOutputVerifier {
	if certificate.Profile != EngineEmueraEM || certificate.Authority == nil || !certificate.Authority.Valid() ||
		certificate.Authority.Profile() != certificate.Profile || certificate.Authority.PolicyRevision() != certificate.NamePolicy.Revision() ||
		!certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) || owner == "" {
		return nil
	}
	catalog := certificate.Authority.Catalog()
	function, ok := engine.CurrentSourceFunction(certificate.Authority, owner)
	var eventHeader *proofsource.Header
	if !ok && catalog != nil && certificate.FunctionIdentity != "" {
		function, ok = engine.CurrentSourceEvent(certificate.Authority, owner, certificate.FunctionIdentity)
		if ok {
			snapshot, found := catalog.InspectEventSnapshot(owner, certificate.FunctionIdentity)
			if !found || !snapshot.Valid() {
				return nil
			}
			header := snapshot.Header()
			eventHeader = &header
		}
	}
	if catalog == nil || !ok {
		return nil
	}
	index := 0
	for _, node := range function.CFG.Nodes {
		if index < len(certificate.Nodes) && node.Source == certificate.Nodes[index].Source {
			index++
			continue
		}
		if !strings.HasPrefix(node.Source, "#") {
			return nil
		}
	}
	for index < len(certificate.Nodes) && certificate.Nodes[index].Source == "" {
		index++
	}
	if index != len(certificate.Nodes) {
		return nil
	}
	certificate = runtimeFactConservativeCFG(certificate)
	compiled := Compile(certificate)
	if compiled == nil {
		return nil
	}
	v := &DataTableColumnOutputVerifier{
		certificate: certificate, owner: owner, catalog: catalog, compiled: compiled,
		operations:  make([]dataTableSchemaOperation, len(certificate.Nodes)),
		columns:     map[string]int{"ID": 0},
		columnNames: []string{"id"},
		created:     make(map[string]bool),
		keyIDs:      make(map[string]int),
		eventHeader: eventHeader,
	}
	if function.CFG.FunctionIdentity == certificate.FunctionIdentity && len(function.CFG.Nodes) == len(certificate.Nodes) {
		matched := true
		for i := range certificate.Nodes {
			if function.CFG.Nodes[i].Source != certificate.Nodes[i].Source {
				matched = false
				break
			}
		}
		if matched {
			v.sourceIdentity = function.CFG.FunctionIdentity
			v.sourceNodes = function.CFG.Nodes
			for _, line := range function.SourceLines {
				if line.Active {
					if line.Ambiguous {
						v.statements = append(v.statements, 0)
					} else {
						v.statements = append(v.statements, line.ID)
					}
				}
			}
		}
	}
	if len(variableSizes) != 0 {
		v.variableSizes = variableSizes[0]
	}
	v.referenceParameters = dataTableReferenceParameters(function, certificate.NamePolicy, certificate.SyntaxPolicy)
	for i, node := range certificate.Nodes {
		op := v.schemaOperation(i, node.Source)
		op.site = i
		v.operations[i] = op
		if op.valid && op.name == "DT_CREATE" {
			v.created[op.key] = true
			if _, exists := v.keyIDs[op.key]; !exists {
				v.keyIDs[op.key] = len(v.keyIDs)
			}
		}
		if op.valid && op.name == "DT_COLUMN_ADD" {
			column := strings.ToUpper(op.column)
			if _, exists := v.columns[column]; !exists {
				v.columns[column] = len(v.columns)
				v.columnNames = append(v.columnNames, op.column)
			}
		}
	}
	return v
}

func dataTableReferenceParameters(function engine.SummaryFunction, names NamePolicy, policy SyntaxPolicy) map[string]bool {
	declarations := map[string]bool{}
	duplicates := map[string]bool{}
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return nil
		}
		if !line.Active {
			continue
		}
		command, rest := sourceCommandWithPolicy(strings.TrimSpace(line.Source), policy)
		if command == "" || strings.HasPrefix(command, ";") {
			continue
		}
		if !strings.HasPrefix(command, "#") {
			break
		}
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		parts, ok := syntax.SplitTopLevel(rest)
		if !ok || len(parts) == 0 {
			return nil
		}
		head, _, initialized := strings.Cut(parts[0], "=")
		fields := strings.Fields(head)
		if len(fields) == 0 {
			continue
		}
		name, known := names.Normalize(NameVariables, fields[len(fields)-1])
		if !known {
			return nil
		}
		if _, exists := declarations[name]; exists {
			duplicates[name] = true
		}
		declarations[name] = command == "#DIM" && !initialized && len(fields) == 2 && strings.EqualFold(fields[0], "REF") &&
			len(parts) == 2 && strings.TrimSpace(parts[1]) == "0" && slices.ContainsFunc(function.Parameters, func(parameter string) bool {
			return names.Equal(NameVariables, parameter, name)
		})
	}
	for name := range duplicates {
		declarations[name] = false
	}
	return declarations
}

func (v *DataTableColumnOutputVerifier) Overflow(at, limit int) bool {
	if v == nil || v.certificate.Authority == nil || !v.certificate.Authority.Valid() ||
		!v.catalog.HasPrivateSnapshot() && !v.catalog.SnapshotCurrent() ||
		at < 0 || at >= len(v.operations) || limit < 1 {
		return false
	}
	key, size, known := v.columnNamesOutput(at)
	if !known || size != limit || !v.created[key] {
		return false
	}
	schema := v.schemaAt(key, at)
	return schema.kind == dataTableSchemaPresent && schema.minimum > limit
}

func (v *DataTableColumnOutputVerifier) columnNamesOutput(at int) (string, int, bool) {
	name, args, ok := dataTableColumnSourceCallRelaxed(v.certificate, v.certificate.Nodes[at].Source)
	if !ok || name != "DT_COLUMN_NAMES" || len(args) < 1 || len(args) > 2 {
		return "", 0, false
	}
	output := "RESULTS"
	omitted := len(args) == 1 || strings.TrimSpace(args[1]) == ""
	var index int
	var folded bool
	if !omitted && !withSourceExpressionNamePolicy(args[1], v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		if expression.Kind() != syntax.Identifier && expression.Kind() != syntax.Array {
			return false
		}
		output = expression.Symbol()
		if expression.Kind() == syntax.Array {
			indexes := expression.Args()
			if len(indexes) != 1 {
				return false
			}
			var complete bool
			index, folded, complete = v.dataTableIndexConstruction(indexes[0])
			return complete
		}
		return true
	}) {
		return "", 0, false
	}
	locals := v.localDeclarations(proofsource.DeclarationArray, output)
	globals := v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", output)
	var size int
	if v.certificate.NamePolicy.Equal(NameVariables, output, "RESULTS") && (omitted || len(locals)+len(globals) == 0) {
		var known bool
		size, known = v.variableSizes.resultsArraySize()
		if !known {
			return "", 0, false
		}
	} else {
		if len(locals)+len(globals) != 1 {
			return "", 0, false
		}
		declaration := append(locals, globals...)[0]
		if declaration.Ambiguous || !declaration.StringType || declaration.CharacterData ||
			len(declaration.Dimensions) != 1 {
			return "", 0, false
		}
		size = declaration.Dimensions[0]
	}
	if size < 1 || folded && (index < 0 || index >= size) {
		return "", 0, false
	}
	key, known := dataTableColumnLiteral(args[0])
	return key, size, known
}

func (v *DataTableColumnOutputVerifier) localDeclarations(kind proofsource.DeclarationKind, name string) []proofsource.Declaration {
	declarations := v.catalog.SourceDeclarations(kind, v.owner, name)
	if v.eventHeader == nil {
		return declarations
	}
	var matched []proofsource.Declaration
	for _, declaration := range declarations {
		if declaration.File == v.eventHeader.File && declaration.OwnerID == v.eventHeader.ID {
			matched = append(matched, declaration)
		}
	}
	return matched
}

func (v *DataTableColumnOutputVerifier) TypeValidationReached(at int) bool {
	if v == nil || v.certificate.Authority == nil || !v.certificate.Authority.Valid() ||
		!v.catalog.HasPrivateSnapshot() && !v.catalog.SnapshotCurrent() || at < 0 || at >= len(v.operations) {
		return false
	}
	name, args, ok := dataTableColumnSourceCallRelaxed(v.certificate, v.certificate.Nodes[at].Source)
	if !ok || name != "DT_COLUMN_ADD" || len(args) < 3 || len(args) > 4 {
		return false
	}
	key, keyOK := dataTableColumnLiteral(args[0])
	column, columnOK := dataTableColumnLiteral(args[1])
	if !keyOK || !columnOK {
		return false
	}
	if len(args) == 4 && strings.TrimSpace(args[3]) != "" && !withSourceExpressionNamePolicy(args[3], v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		_, _, complete := v.dataTableIndexConstruction(expression)
		return complete
	}) {
		return false
	}
	schema := v.schemaAt(key, at)
	if schema.kind != dataTableSchemaPresent {
		return false
	}
	if column == "" {
		return true
	}
	if schema.uncertainNames || !dataTableColumnNameSupported(column) {
		return v.dataTableColumnDefinitelyAbsent(schema, column)
	}
	id, exists := v.columns[strings.ToUpper(column)]
	return !exists || schema.names[id/64]&(uint64(1)<<uint(id%64)) == 0
}

func (v *DataTableColumnOutputVerifier) dataTableColumnDefinitelyAbsent(schema dataTableSchema, column string) bool {
	if schema.automaticNames {
		if schema.automaticCeiling < 0 {
			if dataTableAutomaticNameMayMatch(column) {
				return false
			}
		} else {
			for i := 1; i <= schema.automaticCeiling; i++ {
				if dataTableColumnsMayEqual(column, "Column"+strconv.Itoa(i)) {
					return false
				}
			}
		}
	}
	for wordIndex, word := range schema.names {
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			index := wordIndex*64 + bit
			if index >= len(v.columnNames) || dataTableColumnsMayEqual(v.columnNames[index], column) {
				return false
			}
			word &^= uint64(1) << uint(bit)
		}
	}
	return true
}

func dataTableAutomaticNameMayMatch(column string) bool {
	ascii, han := dataTableColumnCharacters(column)
	if !ascii {
		return !han
	}
	suffix, ok := strings.CutPrefix(dataTableColumnASCIISkeleton(column), "COLUMN")
	if !ok || suffix == "" {
		return false
	}
	for _, digit := range suffix {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func (v *DataTableColumnOutputVerifier) schemaAt(key string, at int) dataTableSchema {
	id, ok := v.keyIDs[key]
	if !ok {
		return dataTableSchema{kind: dataTableSchemaUnknown}
	}
	if v.states == nil {
		v.computeSchemas()
	}
	if at < 0 || at >= len(v.states) {
		return dataTableSchema{kind: dataTableSchemaUnknown}
	}
	return dataTableSchemaLookup(v.states[at], id, bits.Len(uint(len(v.keyIDs)-1)))
}

func (v *DataTableColumnOutputVerifier) dataTableIndexConstruction(expression syntax.Ref) (int, bool, bool) {
	node := expression.Node()
	switch expression.Kind() {
	case syntax.Integer:
		return expression.Value(), true, true
	case syntax.Identifier:
		if constant, known := v.dataTableIntegerConstant(expression.Symbol()); known {
			return constant, true, true
		}
		_, known := v.dataTableIntegerVariableLimit(expression.Symbol())
		return 0, false, known
	case syntax.Array:
		arguments := expression.Args()
		if len(arguments) != 1 {
			return 0, false, false
		}
		index, folded, complete := v.dataTableIndexConstruction(arguments[0])
		name := expression.Symbol()
		source := v.catalog.SourceIndex()
		if complete && (!folded || index > 0) && v.certificate.NamePolicy.Equal(NameVariables, name, "RAND") &&
			source != nil && !source.Incomplete() &&
			len(v.localDeclarations(proofsource.DeclarationArray, name)) == 0 &&
			len(v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) == 0 {
			return 0, false, true
		}
		limit, known := v.dataTableIntegerVariableLimit(name)
		if !complete || !known || folded && limit != -2 && (index < 0 || limit >= 0 && index >= limit || limit == -1 && index != 0) {
			return 0, false, false
		}
		return 0, false, true
	case syntax.Call:
		return v.dataTableCallConstruction(expression)
	case syntax.Unary:
		if expression.Symbol() == "++" || expression.Symbol() == "--" || expression.Symbol() == "++post" || expression.Symbol() == "--post" {
			target := expression.Child(node.Left)
			if target.Kind() != syntax.Identifier {
				return 0, false, false
			}
			limit, known := v.dataTableIntegerVariableLimit(target.Symbol())
			return 0, false, known && limit != -2
		}
		if expression.Symbol() != "+" && expression.Symbol() != "-" && expression.Symbol() != "!" && expression.Symbol() != "~" {
			return 0, false, false
		}
	case syntax.Binary:
	case syntax.Conditional:
	default:
		return 0, false, false
	}
	folded := true
	var values [3]int
	for i, child := range []syntax.ID{node.Left, node.Right, node.Third} {
		if child == 0 {
			continue
		}
		value, childFolded, complete := v.dataTableIndexConstruction(expression.Child(child))
		if !complete {
			return 0, false, false
		}
		values[i] = value
		folded = folded && childFolded
	}
	if !folded {
		return 0, false, true
	}
	var value expr.Value
	var valid bool
	switch expression.Kind() {
	case syntax.Unary:
		value, valid = expr.ReplayUnaryValue(expression.Symbol(), expr.Constant(values[0]), true)
	case syntax.Binary:
		value, valid = expr.ReplayBinaryValues(expression.Symbol(), expr.Constant(values[0]), true, expr.Constant(values[1]), true)
	case syntax.Conditional:
		if values[0] != 0 {
			value, valid = expr.Constant(values[1]), true
		} else {
			value, valid = expr.Constant(values[2]), true
		}
	}
	return value.Min, valid && value.Constant(), valid && value.Constant()
}

func (v *DataTableColumnOutputVerifier) dataTableCallConstruction(expression syntax.Ref) (int, bool, bool) {
	name, known := verifierBuiltinName(expression.Symbol(), v.certificate.NamePolicy, v.certificate.Authority)
	args := expression.Args()
	if !known {
		return 0, false, false
	}
	if _, available := verifierContractForCall(name, VerifierMethodKind, v.certificate.Profile, len(args)); !available {
		return 0, false, false
	}
	switch name {
	case "ABS", "GETBIT", "LIMIT", "MAX", "MIN", "SIGN":
	default:
		return 0, false, false
	}
	values := make([]expr.Value, len(args))
	folded := true
	for i, arg := range args {
		value, constant, complete := v.dataTableIndexConstruction(arg)
		if !complete {
			return 0, false, false
		}
		folded = folded && constant
		values[i] = expr.Constant(value)
	}
	if !folded {
		return 0, false, true
	}
	if name == "LIMIT" && len(values) == 3 {
		value := values[0].Min
		if value < values[1].Min {
			value = values[1].Min
		} else if value > values[2].Min {
			value = values[2].Min
		}
		return value, true, true
	}
	if (name == "MAX" || name == "MIN") && len(values) > 0 {
		value := values[0].Min
		for _, arg := range values[1:] {
			if name == "MAX" {
				value = max(value, arg.Min)
			} else {
				value = min(value, arg.Min)
			}
		}
		return value, true, true
	}
	value, ok := expr.BuiltinResultUnprofiled(name, values)
	return value.Min, ok && value.Constant(), ok && value.Constant()
}

func (v *DataTableColumnOutputVerifier) dataTableIntegerConstant(name string) (int, bool) {
	normalized, known := v.certificate.NamePolicy.Normalize(NameVariables, name)
	if !known || v.referenceParameters == nil || v.referenceParameters[normalized] {
		return 0, false
	}
	scope := ""
	if _, local := v.referenceParameters[normalized]; local || len(v.localDeclarations(proofsource.DeclarationArray, name)) != 0 {
		scope = v.owner
	}
	declarations := v.catalog.SourceDeclarations(proofsource.DeclarationConst, scope, name)
	if scope != "" && v.eventHeader != nil {
		declarations = v.localDeclarations(proofsource.DeclarationConst, name)
	}
	if len(declarations) != 1 || declarations[0].Ambiguous || !declarations[0].Value.Constant() {
		return 0, false
	}
	value := declarations[0].Value
	if _, ok := v.catalog.IssueConstDeclaration(scope, name, value); !ok {
		return 0, false
	}
	return value.Min, true
}

func (v *DataTableColumnOutputVerifier) dataTableNumericConstant(source string) (int, bool) {
	var result int
	known := withSourceExpressionNamePolicy(source, v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		value, folded, complete := v.dataTableIndexConstruction(expression)
		result = value
		return folded && complete
	})
	return result, known
}

func (v *DataTableColumnOutputVerifier) dataTableNumericValueSafe(expression syntax.Ref) bool {
	_, folded, complete := v.dataTableIndexConstruction(expression)
	if !complete || folded {
		return complete
	}
	switch expression.Kind() {
	case syntax.Identifier:
		limit, known := v.dataTableIntegerVariableLimit(expression.Symbol())
		return known && limit != -2
	case syntax.Array:
		args := expression.Args()
		if len(args) != 1 {
			return false
		}
		index, constant, ok := v.dataTableIndexConstruction(args[0])
		if !ok || !constant {
			return false
		}
		if normalized, known := v.certificate.NamePolicy.Normalize(NameVariables, expression.Symbol()); known &&
			v.certificate.NamePolicy.Equal(NameVariables, normalized, "RAND") && !v.referenceParameters[normalized] &&
			len(v.localDeclarations(proofsource.DeclarationArray, normalized)) == 0 &&
			len(v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", normalized)) == 0 {
			return index > 0
		}
		limit, known := v.dataTableIntegerVariableLimit(expression.Symbol())
		return known && limit != -2 && index >= 0 && (limit >= 0 && index < limit || limit == -1 && index == 0)
	case syntax.Call:
		name, known := verifierBuiltinName(expression.Symbol(), v.certificate.NamePolicy, v.certificate.Authority)
		if !known || name != "LIMIT" && name != "MAX" && name != "MIN" && name != "SIGN" {
			return false
		}
		for _, arg := range expression.Args() {
			if !v.dataTableNumericValueSafe(arg) {
				return false
			}
		}
		return true
	}
	return false
}

func (v *DataTableColumnOutputVerifier) dataTableStringValueSafe(expression syntax.Ref) bool {
	if expression.Kind() == syntax.String {
		return true
	}
	if expression.Kind() != syntax.Identifier {
		return false
	}
	name := expression.Symbol()
	locals := v.localDeclarations(proofsource.DeclarationArray, name)
	globals := v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if len(locals)+len(globals) != 1 {
		return false
	}
	declaration := append(locals, globals...)[0]
	if declaration.Ambiguous || !declaration.StringType || declaration.CharacterData ||
		len(declaration.Dimensions) != 1 || declaration.Dimensions[0] < 1 {
		return false
	}
	command, operands := sourceCommandWithPolicy(declaration.Source, v.certificate.SyntaxPolicy)
	if command != "#DIMS" {
		return false
	}
	head, _, _ := strings.Cut(operands, ",")
	for field := range strings.FieldsSeq(head) {
		if strings.EqualFold(field, "CONST") || strings.EqualFold(field, "REF") {
			return false
		}
	}
	return true
}

func (v *DataTableColumnOutputVerifier) dataTableSourceValueSafe(source string, stringValue bool) bool {
	return withSourceExpressionNamePolicy(source, v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		if stringValue {
			return v.dataTableStringValueSafe(expression)
		}
		return v.dataTableNumericValueSafe(expression)
	})
}

func (v *DataTableColumnOutputVerifier) dataTableIntegerVariableLimit(name string) (int, bool) {
	locals := v.localDeclarations(proofsource.DeclarationArray, name)
	globals := v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if normalized, known := v.certificate.NamePolicy.Normalize(NameVariables, name); known && v.referenceParameters[normalized] {
		return -2, true
	}
	if len(locals)+len(globals) == 0 {
		normalized, known := v.certificate.NamePolicy.Normalize(NameVariables, name)
		if !known || v.referenceParameters == nil {
			return 0, false
		}
		if _, declared := v.referenceParameters[normalized]; declared {
			return 0, false
		}
		if source := v.catalog.SourceIndex(); source == nil || source.Incomplete() {
			return 0, false
		}
		name = normalized
		spec, known := pkcontracts.SystemVariable(name)
		if !known || !spec.EmueraEM || spec.Value != pkcontracts.VariableInteger ||
			spec.Rank != 1 || spec.Constant || spec.Storage == pkcontracts.VariableCharacter ||
			spec.Storage == pkcontracts.VariableEngine || !v.variableSizes.systemAvailable(name, v.certificate.NamePolicy) {
			return 0, false
		}
		if dimensions, ok := v.variableSizes.Dimensions(name, v.certificate.NamePolicy); ok && len(dimensions) == 1 {
			return dimensions[0], true
		}
		return -1, true
	}
	if len(locals)+len(globals) != 1 {
		return 0, false
	}
	declaration := append(locals, globals...)[0]
	if declaration.Ambiguous || declaration.StringType || declaration.CharacterData || len(declaration.Dimensions) != 1 {
		return 0, false
	}
	command, operands := sourceCommandWithPolicy(declaration.Source, v.certificate.SyntaxPolicy)
	if command == "#LOCALSIZE" && declaration.Dimensions[0] > 0 && v.certificate.NamePolicy.Equal(NameVariables, name, "LOCAL") {
		return declaration.Dimensions[0], true
	}
	if command != "#DIM" {
		return 0, false
	}
	head, _, _ := strings.Cut(operands, ",")
	for field := range strings.FieldsSeq(head) {
		if strings.EqualFold(field, "CONST") {
			return 0, false
		}
		if strings.EqualFold(field, "REF") {
			return -2, true
		}
	}
	if declaration.Dimensions[0] < 1 {
		return 0, false
	}
	return declaration.Dimensions[0], true
}

func (v *DataTableColumnOutputVerifier) schemaKey(at int, source string) (string, bool) {
	if value, ok := dataTableColumnLiteral(source); ok {
		return value, true
	}
	var name string
	if !withSourceExpressionNamePolicy(source, v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		if expression.Kind() != syntax.Identifier {
			return false
		}
		name = expression.Symbol()
		return true
	}) {
		return "", false
	}
	declarations := v.localDeclarations(proofsource.DeclarationArray, name)
	if len(declarations) != 1 || declarations[0].Ambiguous || !declarations[0].StringType ||
		len(v.catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
		return "", false
	}
	fields := strings.Fields(declarations[0].Source)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "#DIMS") || !v.certificate.NamePolicy.Equal(NameVariables, fields[1], name) {
		return "", false
	}
	reachable := v.compiled.Reachable(nil)
	if v.keyFacts == nil {
		v.keyFacts = make(map[string]map[int]schemaKeyResult)
	}
	facts := v.keyFacts[name]
	if facts == nil {
		facts = make(map[int]schemaKeyResult)
		v.keyFacts[name] = facts
	}
	visiting := make(map[int]bool)
	var resolve func(int) (string, bool)
	resolve = func(node int) (string, bool) {
		if value, found := facts[node]; found {
			return value.value, value.known
		}
		if node <= 0 || visiting[node] {
			return "", false
		}
		visiting[node] = true
		defer delete(visiting, node)
		parents := v.compiled.Predecessors(node, reachable)
		if len(parents) == 0 {
			return "", false
		}
		var value string
		for i, parent := range parents {
			at := int(parent)
			text := strings.TrimSpace(v.certificate.Nodes[at].Source)
			left, right, operator, assignment := summarySourceAssignmentParts(text)
			var current string
			var known bool
			if assignment && operator == "'=" && v.certificate.NamePolicy.Equal(NameVariables, strings.TrimSpace(left), name) {
				current, known = dataTableColumnLiteral(right)
			} else {
				command, args, call := dataTableColumnSourceCallRelaxed(v.certificate, text)
				preserves := false
				if call && (command == "DT_CREATE" || command == "DT_RELEASE") && len(args) == 1 {
					_, literal := dataTableColumnLiteral(args[0])
					preserves = literal || v.certificate.NamePolicy.Equal(NameVariables, strings.TrimSpace(args[0]), name)
				}
				if !preserves {
					witness := lineage.RuntimeStatementPreservationWitness{
						Source: text, SourceNode: at, FunctionOwner: v.owner, Fact: name,
						NamePolicy: v.certificate.NamePolicy, SyntaxPolicy: v.certificate.SyntaxPolicy,
					}
					for _, declaration := range declarations {
						witness.Declarations = append(witness.Declarations, lineage.MutationDeclaration{Name: declaration.Name, Source: declaration.Source})
					}
					if assignment {
						for _, declaration := range v.localDeclarations(proofsource.DeclarationArray, strings.TrimSpace(left)) {
							witness.Declarations = append(witness.Declarations, lineage.MutationDeclaration{Name: declaration.Name, Source: declaration.Source})
						}
					}
					preserves = lineage.VerifyRuntimeStatementPreservationWithCFG(witness, v.certificate).Certified
				}
				if preserves {
					current, known = resolve(at)
				}
			}
			if !known || i != 0 && current != value {
				facts[node] = schemaKeyResult{}
				return "", false
			}
			value = current
		}
		facts[node] = schemaKeyResult{value: value, known: true}
		return value, true
	}
	return resolve(at)
}

func (v *DataTableColumnOutputVerifier) schemaOperation(at int, source string) dataTableSchemaOperation {
	name, args, ok := dataTableColumnSourceCallRelaxed(v.certificate, source)
	if ok && (name == "DT_CLEAR" || name == "DT_NOCASE" || name == "DT_COLUMN_EXIST") {
		for i, arg := range args {
			if !v.dataTableSourceValueSafe(arg, name != "DT_NOCASE" || i == 0) {
				return dataTableSchemaOperation{}
			}
		}
		if name == "DT_NOCASE" {
			key, known := dataTableColumnLiteral(args[0])
			return dataTableSchemaOperation{name: name, key: key, valid: known}
		}
		return dataTableSchemaOperation{preserves: true}
	}
	if ok && (name == "DT_RELEASE" || name == "DT_CREATE" || name == "DT_COLUMN_ADD") {
		op := dataTableSchemaOperation{name: name}
		if len(args) == 0 {
			return op
		}
		op.key, op.valid = v.schemaKey(at, args[0])
		if !op.valid || name != "DT_COLUMN_ADD" {
			op.valid = op.valid && len(args) == 1
			return op
		}
		if len(args) < 2 || len(args) > 4 {
			op.valid = false
			return op
		}
		op.column, op.valid = dataTableColumnLiteral(args[1])
		if len(args) >= 3 {
			value, known := runtimeFactLiteral(args[2])
			if !known {
				integer, constant := v.dataTableNumericConstant(args[2])
				value, known = expr.Constant(integer), constant
			}
			op.valid = op.valid && known && expr.DataTableColumnTypeValid(value)
		}
		if len(args) == 4 {
			op.valid = op.valid && v.dataTableSourceValueSafe(args[3], false)
		}
		return op
	}
	name, args, ok = dataTableColumnSourceCall(v.certificate, source)
	if ok && name == "DT_COLUMN_NAMES" && len(args) >= 1 && len(args) <= 2 {
		key, known := dataTableColumnLiteral(args[0])
		if len(args) == 2 && strings.TrimSpace(args[1]) != "" {
			known = known && withSourceExpressionNamePolicy(args[1], v.certificate.NamePolicy, v.certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
				if expression.Kind() == syntax.Identifier {
					return true
				}
				if expression.Kind() != syntax.Array {
					return false
				}
				for _, selector := range expression.Args() {
					if _, _, complete := v.dataTableIndexConstruction(selector); !complete {
						return false
					}
				}
				return true
			})
		}
		return dataTableSchemaOperation{name: name, key: key, valid: known}
	}
	return dataTableSchemaOperation{preserves: dataTableColumnSourcePreserves(v.certificate, source)}
}

func (v *DataTableColumnOutputVerifier) computeSchemas() {
	v.states = make([]*dataTableSchemaTrie, len(v.operations))
	if len(v.states) == 0 {
		return
	}
	depth := bits.Len(uint(len(v.keyIDs) - 1))
	queue := []int{0}
	queued := make([]bool, len(v.states))
	reached := make([]bool, len(v.states))
	queued[0] = true
	reached[0] = true
	for head := 0; head < len(queue); head++ {
		at := queue[head]
		queued[at] = false
		out := v.states[at]
		op := v.operations[at]
		if op.name == "DT_COLUMN_NAMES" && op.valid {
			key, limit, known := v.columnNamesOutput(at)
			id, exists := v.keyIDs[key]
			if known && exists {
				schema := dataTableSchemaLookup(out, id, depth)
				if schema.kind == dataTableSchemaPresent && schema.minimum > limit {
					continue
				}
			}
		}
		if op.name == "DT_NOCASE" && op.valid {
			id, known := v.keyIDs[op.key]
			if !known || dataTableSchemaLookup(out, id, depth).kind == dataTableSchemaUnknown {
				out = nil
			}
		} else if !op.valid {
			if op.name != "" || !op.preserves {
				out = nil
			}
		} else if id, ok := v.keyIDs[op.key]; ok {
			before := dataTableSchemaLookup(out, id, depth)
			after := v.transferSchema(before, op, op.key)
			out = dataTableSchemaSet(out, id, depth, after)
		}
		for _, target := range v.compiled.Successors(at) {
			next := int(target)
			if next >= len(v.states) {
				continue
			}
			joined := out
			if reached[next] {
				joined = dataTableSchemaJoin(v.states[next], out, depth)
			}
			if !reached[next] || joined != v.states[next] {
				reached[next] = true
				v.states[next] = joined
				if !queued[next] {
					queue = append(queue, next)
					queued[next] = true
				}
			}
		}
	}
}

func dataTableSchemaLookup(node *dataTableSchemaTrie, id, depth int) dataTableSchema {
	for node != nil && depth > 0 {
		depth--
		if id&(1<<depth) == 0 {
			node = node.left
		} else {
			node = node.right
		}
	}
	if node == nil {
		return dataTableSchema{kind: dataTableSchemaUnknown}
	}
	return node.schema
}

func dataTableSchemaSet(node *dataTableSchemaTrie, id, depth int, schema dataTableSchema) *dataTableSchemaTrie {
	if depth == 0 {
		if schema.kind == dataTableSchemaUnknown {
			return nil
		}
		if node != nil && node.schema.kind == schema.kind && node.schema.minimum == schema.minimum && node.schema.uncertainNames == schema.uncertainNames && node.schema.uncertainASCII == schema.uncertainASCII && node.schema.automaticNames == schema.automaticNames && node.schema.automaticCeiling == schema.automaticCeiling && slices.Equal(node.schema.names, schema.names) && slices.Equal(node.schema.automaticSites, schema.automaticSites) {
			return node
		}
		return &dataTableSchemaTrie{schema: schema}
	}
	var left, right *dataTableSchemaTrie
	if node != nil {
		left, right = node.left, node.right
	}
	depth--
	if id&(1<<depth) == 0 {
		left = dataTableSchemaSet(left, id, depth, schema)
	} else {
		right = dataTableSchemaSet(right, id, depth, schema)
	}
	if node != nil && node.left == left && node.right == right {
		return node
	}
	if left == nil && right == nil {
		return nil
	}
	return &dataTableSchemaTrie{left: left, right: right}
}

func dataTableSchemaJoin(left, right *dataTableSchemaTrie, depth int) *dataTableSchemaTrie {
	if left == right {
		return left
	}
	if left == nil || right == nil {
		return nil
	}
	if depth == 0 {
		joined, changed := joinDataTableSchema(left.schema, right.schema)
		if !changed {
			return left
		}
		if joined.kind == dataTableSchemaUnknown {
			return nil
		}
		return &dataTableSchemaTrie{schema: joined}
	}
	first := dataTableSchemaJoin(left.left, right.left, depth-1)
	second := dataTableSchemaJoin(left.right, right.right, depth-1)
	if first == left.left && second == left.right {
		return left
	}
	if first == nil && second == nil {
		return nil
	}
	return &dataTableSchemaTrie{left: first, right: second}
}

func (v *DataTableColumnOutputVerifier) transferSchema(state dataTableSchema, op dataTableSchemaOperation, key string) dataTableSchema {
	if op.name == "" {
		if !op.preserves {
			return dataTableSchema{kind: dataTableSchemaUnknown}
		}
		return state
	}
	if !op.valid {
		return dataTableSchema{kind: dataTableSchemaUnknown}
	}
	if op.key != key {
		return state
	}
	switch op.name {
	case "DT_RELEASE":
		return dataTableSchema{kind: dataTableSchemaMissing}
	case "DT_CREATE":
		if state.kind == dataTableSchemaMissing {
			names := make([]uint64, (len(v.columns)+63)/64)
			names[0] = 1
			return dataTableSchema{kind: dataTableSchemaPresent, minimum: 1, names: names}
		}
	case "DT_COLUMN_ADD":
		if state.kind == dataTableSchemaPresent {
			if op.column == "" {
				word, mask := op.site/64, uint64(1)<<uint(op.site%64)
				if len(state.automaticSites) != 0 && state.automaticSites[word]&mask != 0 {
					state.automaticCeiling = -1
					return state
				}
				if state.automaticCeiling >= 0 {
					ceiling := 1
					for _, sites := range state.automaticSites {
						ceiling += bits.OnesCount64(sites)
					}
					for wordIndex, names := range state.names {
						for names != 0 {
							bit := bits.TrailingZeros64(names)
							index := wordIndex*64 + bit
							if index >= len(v.columnNames) || dataTableAutomaticNameMayMatch(v.columnNames[index]) {
								ceiling++
							}
							names &= names - 1
						}
					}
					state.automaticCeiling = max(state.automaticCeiling, ceiling)
				}
				if len(state.automaticSites) == 0 {
					state.automaticSites = make([]uint64, (len(v.operations)+63)/64)
				} else {
					state.automaticSites = append([]uint64(nil), state.automaticSites...)
				}
				state.automaticSites[word] |= mask
				state.minimum++
				state.uncertainNames = true
				state.uncertainASCII = true
				state.automaticNames = true
				return state
			}
			id := v.columns[strings.ToUpper(op.column)]
			if state.names[id/64]&(uint64(1)<<uint(id%64)) == 0 {
				supported := dataTableColumnNameSupported(op.column)
				if supported && !state.uncertainASCII || v.dataTableColumnDefinitelyAbsent(state, op.column) {
					state.minimum++
				}
				state.names = append([]uint64(nil), state.names...)
				state.names[id/64] |= uint64(1) << uint(id%64)
				state.uncertainNames = state.uncertainNames || !supported
				_, han := dataTableColumnCharacters(op.column)
				state.uncertainASCII = state.uncertainASCII || !supported && !han
			}
		}
	}
	return state
}

func joinDataTableSchema(previous, incoming dataTableSchema) (dataTableSchema, bool) {
	if previous.kind == dataTableSchemaUnreachable {
		return incoming, true
	}
	if previous.kind == dataTableSchemaUnknown {
		return previous, false
	}
	if previous.kind != incoming.kind {
		return dataTableSchema{kind: dataTableSchemaUnknown}, true
	}
	if previous.kind != dataTableSchemaPresent {
		return previous, false
	}
	result := previous
	result.uncertainNames = previous.uncertainNames || incoming.uncertainNames
	result.uncertainASCII = previous.uncertainASCII || incoming.uncertainASCII
	result.automaticNames = previous.automaticNames || incoming.automaticNames
	if previous.automaticCeiling < 0 || incoming.automaticCeiling < 0 {
		result.automaticCeiling = -1
	} else {
		result.automaticCeiling = max(previous.automaticCeiling, incoming.automaticCeiling)
	}
	var sites []uint64
	if len(previous.automaticSites) != 0 || len(incoming.automaticSites) != 0 {
		sites = make([]uint64, max(len(previous.automaticSites), len(incoming.automaticSites)))
		copy(sites, previous.automaticSites)
		for i, word := range incoming.automaticSites {
			sites[i] |= word
		}
		if slices.Equal(sites, previous.automaticSites) {
			sites = nil
		} else {
			result.automaticSites = sites
		}
	}
	if incoming.minimum < result.minimum {
		result.minimum = incoming.minimum
	}
	var names []uint64
	for i, value := range previous.names {
		merged := value | incoming.names[i]
		if merged != value {
			if names == nil {
				names = append([]uint64(nil), previous.names...)
			}
			names[i] = merged
		}
	}
	if names == nil && sites == nil && result.minimum == previous.minimum && result.uncertainNames == previous.uncertainNames && result.uncertainASCII == previous.uncertainASCII && result.automaticNames == previous.automaticNames && result.automaticCeiling == previous.automaticCeiling {
		return previous, false
	}
	if names != nil {
		result.names = names
	}
	return result, true
}
