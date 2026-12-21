package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/resource"
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// BindDataTableColumnPresenceProof attaches the source-bound result to the
// expression certificate without exposing the kernel evidence type to flow.
func BindDataTableColumnPresenceProof(certificate CFGCertificate, at int, expression *expr.ExprCertificate, node uint32, expressionSource string, statement uint32) bool {
	if expression == nil || node == 0 || int(node) >= len(expression.Nodes) || expression.Source != expressionSource ||
		at < 0 || at >= len(certificate.Nodes) || expression.Profile != certificate.Profile ||
		expression.NamePolicy.Revision() != certificate.NamePolicy.Revision() || expression.SyntaxPolicy.Revision() != certificate.SyntaxPolicy.Revision() {
		return false
	}
	name, arguments, known := dataTableColumnSourceCallRelaxed(certificate, certificate.Nodes[at].Source)
	if !known || name != "DT_COLUMN_ADD" {
		return false
	}
	call := *expression
	call.Root = node
	if !expr.VerifySourceExpression(name+"("+strings.Join(arguments, ",")+")", call) {
		return false
	}
	proof, ok := dataTableColumnPresenceProofForExpression(certificate, at, node, expressionSource, statement, expression.FunctionOwner)
	if !ok {
		return false
	}
	if expression.DataTableColumns == nil {
		expression.DataTableColumns = make(map[uint32]evidence.DataTableColumnProof)
	}
	expression.DataTableColumns[node] = proof
	return true
}

func dataTableColumnPresenceProofForExpression(certificate CFGCertificate, at int, node uint32, expressionSource string, statement uint32, owner string) (evidence.DataTableColumnProof, bool) {
	if at < 0 || at >= len(certificate.Nodes) || node == 0 ||
		certificate.Profile != EngineEmueraEM || certificate.Authority == nil || !certificate.Authority.Valid() ||
		certificate.Authority.Profile() != certificate.Profile || certificate.Authority.PolicyRevision() != certificate.NamePolicy.Revision() ||
		!certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) {
		return evidence.DataTableColumnProof{}, false
	}
	if certificate.FunctionIdentity == "" || owner == "" {
		return evidence.DataTableColumnProof{}, false
	}
	{
		function, ok := engine.CurrentSourceFunction(certificate.Authority, owner)
		if !ok || function.CFG.FunctionIdentity != certificate.FunctionIdentity || len(function.CFG.Nodes) != len(certificate.Nodes) {
			return evidence.DataTableColumnProof{}, false
		}
		for index, node := range function.CFG.Nodes {
			if node.Source != certificate.Nodes[index].Source {
				return evidence.DataTableColumnProof{}, false
			}
		}
		position, matched := 0, false
		for _, line := range function.SourceLines {
			if !line.Active {
				continue
			}
			if position == at {
				matched = !line.Ambiguous && line.ID == uint64(statement)
				break
			}
			position++
		}
		if !matched {
			return evidence.DataTableColumnProof{}, false
		}
	}
	name, arguments, ok := dataTableColumnSourceCallRelaxed(certificate, certificate.Nodes[at].Source)
	if !ok || name != "DT_COLUMN_ADD" || len(arguments) < 2 {
		return evidence.DataTableColumnProof{}, false
	}
	key, keyOK := dataTableColumnLiteral(arguments[0])
	column, columnOK := dataTableColumnLiteral(arguments[1])
	if !keyOK || !columnOK || !dataTableColumnNameSupported(column) && !dataTableColumnDistinctFromID(column) {
		return evidence.DataTableColumnProof{}, false
	}
	if !dataTableColumnTypeValidationReached(certificate, at, true, false) {
		return evidence.DataTableColumnProof{}, false
	}
	proof, ok := evidence.IssueDataTableColumnProof(evidence.DataTableColumnProofInput{
		SourceSHA256:     evidence.DigestText(certificate.Nodes[at].Source),
		ExpressionSHA256: evidence.DigestText(expressionSource),
		CatalogDigest:    certificate.Authority.SourceDigest(), FunctionIdentity: certificate.FunctionIdentity,
		PolicyRevision: certificate.NamePolicy.Revision(), SyntaxRevision: certificate.SyntaxPolicy.Revision(),
		Profile: uint8(certificate.Profile), Statement: statement, Node: node,
		Key: key, Column: column, Present: strings.EqualFold(column, "id"),
	})
	return proof, ok
}

func dataTableColumnNameSupported(column string) bool {
	if strings.EqualFold(column, "id") {
		return true
	}
	for index, char := range column {
		if char != '_' && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
			(index == 0 || char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func dataTableColumnDistinctFromID(column string) bool {
	return !dataTableColumnsMayEqual(column, "id")
}

func dataTableColumnsMayEqual(left, right string) bool {
	if strings.EqualFold(left, right) {
		return true
	}
	if leftCounts, ok := dataTableColumnBasicCounts(left); ok {
		if rightCounts, ok := dataTableColumnBasicCounts(right); ok {
			if leftCounts != rightCounts || dataTableColumnDifferentScriptOrder(left, right) {
				return false
			}
		}
	}
	leftASCII, leftHan := dataTableColumnCharacters(left)
	rightASCII, rightHan := dataTableColumnCharacters(right)
	if leftHan && rightASCII || rightHan && leftASCII {
		return false
	}
	if !leftASCII || !rightASCII {
		return true
	}
	if dataTableColumnNameSupported(left) && dataTableColumnNameSupported(right) {
		return false
	}
	return dataTableColumnASCIISkeleton(left) == dataTableColumnASCIISkeleton(right)
}

func dataTableColumnDifferentScriptOrder(left, right string) bool {
	a, b := []rune(left), []rune(right)
	for i := 0; i < min(len(a), len(b)); i++ {
		if (a[i] <= 127) != (b[i] <= 127) {
			return true
		}
	}
	return false
}

func dataTableColumnBasicCounts(column string) ([38]int, bool) {
	var counts [38]int
	for _, char := range column {
		switch {
		case char >= 'a' && char <= 'z':
			counts[char-'a']++
		case char >= 'A' && char <= 'Z':
			counts[char-'A']++
		case char >= '0' && char <= '9':
			counts[26+char-'0']++
		case char == '_':
			counts[36]++
		case char == '-':
			counts[37]++
		case char >= 0x4e00 && char <= 0x9fff, char >= 0xac00 && char <= 0xd7a3:
		default:
			return counts, false
		}
	}
	return counts, true
}

func dataTableColumnCharacters(column string) (ascii, han bool) {
	ascii = true
	for _, char := range column {
		ascii = ascii && char <= 127
		han = han || char >= 0x4e00 && char <= 0x9fff || char >= 0xac00 && char <= 0xd7a3
	}
	return ascii, han
}

func dataTableColumnASCIISkeleton(column string) string {
	var result strings.Builder
	for _, char := range column {
		if char >= 'a' && char <= 'z' {
			char -= 'a' - 'A'
		}
		if char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			result.WriteRune(char)
		}
	}
	return result.String()
}

func dataTableColumnSourceCallRelaxed(certificate CFGCertificate, source string) (string, []string, bool) {
	if sourceContainsEvaluatedFormat(source) {
		return "", nil, false
	}
	rhs := source
	if left, right, _, assignment := summarySourceAssignmentParts(source); assignment {
		if !withSourceExpressionNamePolicy(left, certificate.NamePolicy, certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
			return expression.Kind() == syntax.Identifier
		}) {
			return "", nil, false
		}
		rhs = right
	}
	name, arguments, ok := dataTableColumnCallWithOmitted(rhs, certificate.SyntaxPolicy)
	if !ok {
		command, raw := sourceCommandWithPolicy(strings.TrimSpace(rhs), certificate.SyntaxPolicy)
		if command == "" || strings.TrimSpace(raw) == "" {
			return "", nil, false
		}
		name = command
		arguments, ok = mutation.ArgumentsWithOmitted(raw)
	}
	if !ok {
		return "", nil, false
	}
	name, ok = verifierBuiltinName(name, certificate.NamePolicy, certificate.Authority)
	if !ok {
		return "", nil, false
	}
	_, ok = verifierContractForCall(name, VerifierMethodKind, certificate.Profile, len(arguments))
	return name, arguments, ok
}

// DataTableColumnTypeValidationReached proves that a literal column add cannot
// return before validating its type. Only a freshly created table is modeled.
func DataTableColumnTypeValidationReached(certificate CFGCertificate, at int) bool {
	return dataTableColumnTypeValidationReached(certificate, at, false, true)
}

func dataTableColumnTypeValidationReached(certificate CFGCertificate, at int, allowNestedArguments, requireType bool) bool {
	if certificate.Profile != EngineEmueraEM || certificate.Authority == nil || !certificate.Authority.Valid() ||
		certificate.Authority.Profile() != certificate.Profile || certificate.Authority.PolicyRevision() != certificate.NamePolicy.Revision() ||
		!certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) || at < 0 || at >= len(certificate.Nodes) {
		return false
	}
	name, arguments, ok := dataTableColumnSourceCall(certificate, certificate.Nodes[at].Source)
	if allowNestedArguments {
		name, arguments, ok = dataTableColumnSourceCallRelaxed(certificate, certificate.Nodes[at].Source)
	}
	if !ok || name != "DT_COLUMN_ADD" || len(arguments) < 3 {
		return false
	}
	key, keyOK := dataTableColumnLiteral(arguments[0])
	column, columnOK := dataTableColumnLiteral(arguments[1])
	if !keyOK || !columnOK || requireType && strings.EqualFold(column, "id") {
		return false
	}
	if !dataTableColumnNameSupported(column) && !dataTableColumnDistinctFromID(column) {
		return false
	}
	certificate = runtimeFactConservativeCFG(certificate)
	compiled := Compile(certificate)
	if compiled == nil {
		return false
	}
	reachable := compiled.Reachable(nil)
	if !reachable[at] {
		return false
	}
	type state struct {
		node  int
		fresh bool
	}
	visiting, verified := map[state]bool{}, map[state]bool{}
	var entry func(int, bool) bool
	entry = func(node int, fresh bool) bool {
		if node == 0 {
			return false
		}
		claim := state{node, fresh}
		if verified[claim] {
			return true
		}
		if visiting[claim] {
			return false
		}
		visiting[claim] = true
		defer delete(visiting, claim)
		parents := compiled.Predecessors(node, reachable)
		if len(parents) == 0 {
			return false
		}
		for _, parent := range parents {
			source := certificate.Nodes[parent].Source
			name, args, call := dataTableColumnSourceCall(certificate, source)
			if call && (name == "DT_RELEASE" || name == "DT_CREATE") && len(args) == 1 {
				other, literal := dataTableColumnLiteral(args[0])
				if !literal {
					return false
				}
				if other == key {
					if name == "DT_RELEASE" && !fresh {
						continue
					}
					if name != "DT_CREATE" || !fresh || !entry(int(parent), false) && !entry(int(parent), true) {
						return false
					}
					continue
				}
			} else if !dataTableColumnSourcePreserves(certificate, source) {
				return false
			}
			if !entry(int(parent), fresh) {
				return false
			}
		}
		verified[claim] = true
		return true
	}
	return entry(at, true)
}

func dataTableColumnSourcePreserves(certificate CFGCertificate, source string) bool {
	if dataTableOptionsPreserveSchema(certificate, source) {
		return true
	}
	if sourceContainsEvaluatedFormat(source) || RuntimeStatementEvaluatesSource(source) {
		return false
	}
	for _, name := range sourceCallNamesRaw(source) {
		name, known := verifierBuiltinName(name, certificate.NamePolicy, certificate.Authority)
		if !known {
			return false
		}
		if contract, ok := verifierMethodMetadata(name); !ok || contract.Effect == "engine" {
			return false
		}
	}
	if !resourceMetadataLine(strings.TrimSpace(source)) {
		if _, _, _, assignment := summarySourceAssignmentParts(source); !assignment {
			command, _ := sourceCommandWithPolicy(source, certificate.SyntaxPolicy)
			if contract, ok := verifierCommandMetadata(command); !ok || contract.Effect == "engine" && !runtimePlainPrint(command) && !runtimeFactStructuralCommand(command) {
				return false
			}
		}
	}
	return ResourceSourcePreservesFamily(source, "datatable", certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Authority, certificate.Profile)
}

func dataTableOptionsPreserveSchema(certificate CFGCertificate, source string) bool {
	if certificate.Profile != EngineEmueraEM || sourceContainsEvaluatedFormat(source) || RuntimeStatementEvaluatesSource(source) {
		return false
	}
	command, raw := sourceCommandWithPolicy(syntax.TrimSpace(source, certificate.SyntaxPolicy), certificate.SyntaxPolicy)
	name, known := verifierBuiltinName(command, certificate.NamePolicy, certificate.Authority)
	if !known || name != "DT_COLUMN_OPTIONS" {
		return false
	}
	args, ok := mutation.ArgumentsWithOmitted(raw)
	if !ok || !dataTableOptionsArguments(args, certificate.SyntaxPolicy) {
		return false
	}
	for i, arg := range args {
		if i >= 2 && i%2 == 0 {
			continue
		}
		if _, parsed := syntax.ParseExecution(syntax.NewArena(), syntax.TrimSpace(arg, certificate.SyntaxPolicy), certificate.NamePolicy, certificate.SyntaxPolicy); !parsed {
			return false
		}
		if !ResourceSourcePreservesFamily("PRINTV "+arg, "datatable", certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Authority, certificate.Profile) {
			return false
		}
	}
	return true
}

func dataTableColumnSourceCall(certificate CFGCertificate, source string) (string, []string, bool) {
	if sourceContainsEvaluatedFormat(source) || len(sourceCallNamesRaw(source)) > 1 {
		return "", nil, false
	}
	if left, _, _, assignment := summarySourceAssignmentParts(source); assignment {
		if !withSourceExpressionNamePolicy(left, certificate.NamePolicy, certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
			return expression.Kind() == syntax.Identifier
		}) {
			return "", nil, false
		}
	}
	if len(sourceCallNamesRaw(source)) == 0 {
		command, raw := sourceCommandWithPolicy(strings.TrimSpace(source), certificate.SyntaxPolicy)
		if command == "DT_CREATE" || command == "DT_RELEASE" {
			arguments, parsed := mutation.ArgumentsWithOmitted(raw)
			if parsed && len(arguments) == 1 {
				name, known := verifierBuiltinName(command, certificate.NamePolicy, certificate.Authority)
				if !known {
					return "", nil, false
				}
				_, available := verifierContractForCall(name, VerifierMethodKind, certificate.Profile, len(arguments))
				return name, arguments, available
			}
		}
	}
	name, arguments, kind, ok := resource.ParseStateCall(source, certificate.SyntaxPolicy)
	if !ok {
		rhs := source
		if _, right, _, assignment := summarySourceAssignmentParts(rhs); assignment {
			rhs = right
		}
		name, arguments, ok = dataTableColumnCallWithOmitted(rhs, certificate.SyntaxPolicy)
		if ok {
			kind = VerifierMethodKind
		} else {
			command, raw := sourceCommandWithPolicy(strings.TrimSpace(rhs), certificate.SyntaxPolicy)
			if command != "" && strings.TrimSpace(raw) != "" {
				name = command
				arguments, ok = mutation.ArgumentsWithOmitted(raw)
				kind = VerifierCommandKind
			}
		}
	}
	if !ok {
		return "", nil, false
	}
	name, ok = verifierBuiltinName(name, certificate.NamePolicy, certificate.Authority)
	if !ok {
		return "", nil, false
	}
	_, ok = verifierContractForCall(name, kind, certificate.Profile, len(arguments))
	if !ok && kind == VerifierCommandKind && len(LookupVerifierContracts(name, kind)) == 0 {
		_, ok = verifierContractForCall(name, VerifierMethodKind, certificate.Profile, len(arguments))
	}
	return name, arguments, ok
}

func dataTableColumnLiteral(source string) (string, bool) {
	if sourceContainsEvaluatedFormat(source) {
		return "", false
	}
	value, ok := runtimeFactLiteral(source)
	return value.Text, ok && value.Kind == StringValue
}

// DataTableOptionsNumericColumnReached proves a default option reaches an integer column.
func DataTableOptionsNumericColumnReached(certificate CFGCertificate, at int, owner string, statement uint64, table, column expr.ExprCertificate, reduced bool, cached ...*DataTableColumnOutputVerifier) bool {
	return dataTableOptionsColumnReached(certificate, at, owner, statement, false, table, column, reduced, cached...)
}

func DataTableOptionsStringColumnReached(certificate CFGCertificate, at int, owner string, statement uint64, table, column expr.ExprCertificate, reduced bool, cached ...*DataTableColumnOutputVerifier) bool {
	return dataTableOptionsColumnReached(certificate, at, owner, statement, true, table, column, reduced, cached...)
}

func (v *DataTableColumnOutputVerifier) matchesSource(certificate CFGCertificate, at int, owner string, statement uint64) bool {
	if v == nil || v.catalog == nil || !v.catalog.HasPrivateSnapshot() || v.owner != owner ||
		v.certificate.Authority != certificate.Authority || v.sourceIdentity == "" || v.sourceIdentity != certificate.FunctionIdentity ||
		len(v.sourceNodes) != len(certificate.Nodes) || at < 0 || at >= len(v.statements) || statement == 0 || v.statements[at] != statement {
		return false
	}
	for i := range certificate.Nodes {
		if v.sourceNodes[i].Source != certificate.Nodes[i].Source {
			return false
		}
	}
	return true
}

func dataTableOptionsColumnReached(certificate CFGCertificate, at int, owner string, statement uint64, stringColumn bool, table, columnProof expr.ExprCertificate, reduced bool, cached ...*DataTableColumnOutputVerifier) bool {
	if certificate.Profile != EngineEmueraEM || certificate.Authority == nil || !certificate.Authority.Valid() ||
		certificate.Authority.Profile() != certificate.Profile || certificate.Authority.PolicyRevision() != certificate.NamePolicy.Revision() ||
		!certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) || at < 0 || at >= len(certificate.Nodes) {
		return false
	}
	var sourceNodes []graph.Node
	if len(cached) == 1 && cached[0].matchesSource(certificate, at, owner, statement) {
		sourceNodes = cached[0].sourceNodes
	} else {
		function, ok := engine.CurrentSourceFunction(certificate.Authority, owner)
		if !ok && certificate.FunctionIdentity != "" {
			function, ok = engine.CurrentSourceEvent(certificate.Authority, owner, certificate.FunctionIdentity)
		}
		if !ok || function.CFG.FunctionIdentity != certificate.FunctionIdentity || len(function.CFG.Nodes) != len(certificate.Nodes) {
			return false
		}
		for i := range certificate.Nodes {
			if function.CFG.Nodes[i].Source != certificate.Nodes[i].Source {
				return false
			}
		}
		position, matched := 0, false
		for _, line := range function.SourceLines {
			if !line.Active {
				continue
			}
			if position == at {
				matched = !line.Ambiguous && line.ID == statement
				break
			}
			position++
		}
		if !matched {
			return false
		}
		sourceNodes = function.CFG.Nodes
	}
	certificate.Nodes = sourceNodes
	command, raw := sourceCommandWithPolicy(strings.TrimSpace(certificate.Nodes[at].Source), certificate.SyntaxPolicy)
	if command != "DT_COLUMN_OPTIONS" {
		return false
	}
	args, ok := mutation.ArgumentsWithOmitted(raw)
	if !ok || !dataTableOptionsArguments(args, certificate.SyntaxPolicy) {
		return false
	}
	key, column, known := dataTableOptionsBoundNames(certificate, owner, args, table, columnProof, reduced)
	if !known || column == "" || !dataTableColumnNameSupported(column) {
		return false
	}
	if !stringColumn && strings.EqualFold(column, "id") {
		var v *DataTableColumnOutputVerifier
		if len(cached) == 1 && cached[0] != nil && cached[0].owner == owner &&
			cached[0].certificate.Authority == certificate.Authority &&
			cached[0].certificate.FunctionIdentity == certificate.FunctionIdentity &&
			len(cached[0].certificate.Nodes) == len(certificate.Nodes) {
			v = cached[0]
			for i := range certificate.Nodes {
				if v.certificate.Nodes[i].Source != certificate.Nodes[i].Source {
					v = nil
					break
				}
			}
		}
		if v == nil {
			v = NewDataTableColumnOutputVerifier(certificate, owner)
		}
		if v.OptionsNumericID(at, table, columnProof, reduced) {
			return true
		}
	}
	certificate = runtimeFactConservativeCFG(certificate)
	compiled := Compile(certificate)
	if compiled == nil {
		return false
	}
	reachable := compiled.Reachable(nil)
	if !reachable[at] {
		return false
	}
	type state struct {
		node         int
		added, fresh bool
	}
	visiting, verified := map[state]bool{}, map[state]bool{}
	var entry func(int, bool, bool) bool
	entry = func(node int, added, fresh bool) bool {
		if node == 0 {
			return false
		}
		claim := state{node, added, fresh}
		if verified[claim] {
			return true
		}
		if visiting[claim] {
			return false
		}
		visiting[claim] = true
		defer delete(visiting, claim)
		parents := compiled.Predecessors(node, reachable)
		if len(parents) == 0 {
			return false
		}
		for _, parent := range parents {
			source := certificate.Nodes[parent].Source
			name, values, call := dataTableColumnSourceCall(certificate, source)
			if !call {
				command, raw := sourceCommandWithPolicy(strings.TrimSpace(source), certificate.SyntaxPolicy)
				if command == "DT_COLUMN_ADD" {
					values, call = mutation.ArgumentsWithOmitted(raw)
					name, ok = verifierBuiltinName(command, certificate.NamePolicy, certificate.Authority)
					_, available := verifierContractForCall(name, VerifierMethodKind, certificate.Profile, len(values))
					call = call && ok && available
				}
			}
			if call && name == "DT_COLUMN_ADD" && (len(values) == 2 || len(values) == 3) {
				other, a := dataTableColumnLiteral(values[0])
				col, b := dataTableColumnLiteral(values[1])
				typeMatches := len(values) == 2 && stringColumn
				if len(values) == 3 {
					kind := strings.TrimSpace(values[2])
					typeName, _ := dataTableColumnLiteral(values[2])
					typeMatches = stringColumn && (kind == "5" || typeName == "string") ||
						!stringColumn && (kind == "1" || kind == "2" || kind == "3" || kind == "4" || typeName == "int8" || typeName == "int16" || typeName == "int32" || typeName == "int64")
				}
				if !a || !b || other != key || !strings.EqualFold(col, column) || !typeMatches || added || !fresh {
					return false
				}
				if !entry(int(parent), true, fresh) {
					return false
				}
				continue
			}
			if call && (name == "DT_RELEASE" || name == "DT_CREATE") && len(values) == 1 {
				other, literal := dataTableColumnLiteral(values[0])
				if !literal {
					return false
				}
				if other == key {
					if name == "DT_RELEASE" && !fresh {
						continue
					}
					if name != "DT_CREATE" || !fresh || !added && (stringColumn || !strings.EqualFold(column, "id")) || !entry(int(parent), added, false) {
						return false
					}
					continue
				}
			} else if !dataTableColumnSourcePreserves(certificate, source) {
				return false
			}
			if !entry(int(parent), added, fresh) {
				return false
			}
		}
		verified[claim] = true
		return true
	}
	return entry(at, false, true)
}
