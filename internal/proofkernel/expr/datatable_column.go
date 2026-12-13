package expr

import "github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"

func DataTableColumnTypeValid(value Value) bool {
	if value.Kind == StringValue {
		switch value.Text {
		case "int8", "int16", "int32", "int64", "string":
			return true
		}
		return false
	}
	return value.Constant() && value.Min >= 1 && value.Min <= 5
}

// DataTableColumnPresence returns the source-bound presence of a column for a
// DT_COLUMN_ADD call. Unknown means that no independent freshness proof was
// attached; callers must not treat it as absent.
func DataTableColumnPresence(c ExprCertificate, nodeID uint32) (present, known bool) {
	if nodeID == 0 || int(nodeID) >= len(c.Nodes) || c.DataTableColumns == nil {
		return false, false
	}
	node := c.Nodes[nodeID]
	if node.Kind != ExprCall || node.Symbol != "DT_COLUMN_ADD" {
		return false, false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) < 2 || int(args[0]) >= len(c.Nodes) || int(args[1]) >= len(c.Nodes) {
		return false, false
	}
	key, keyOK := literalStringNode(c.Nodes[args[0]])
	column, columnOK := literalStringNode(c.Nodes[args[1]])
	if !keyOK || !columnOK {
		return false, false
	}
	proof, ok := c.DataTableColumns[nodeID]
	if !ok || !proof.MatchesExpression(evidence.DigestText(c.Source), c.NamePolicy.Revision(), c.SyntaxPolicy.Revision(), uint8(c.Profile), nodeID, key, column) {
		return false, false
	}
	if c.EvaluationSources == nil {
		return false, false
	}
	context, ok := c.EvaluationSources.(EvaluationContextReader)
	if !ok {
		return false, false
	}
	digest, identity, known := context.LookupEvaluationContext(proof.Statement())
	if !known || proof.CatalogDigest() != digest || proof.FunctionIdentity() != identity {
		return false, false
	}
	statement, found := c.EvaluationSources.LookupEvaluationSource(proof.Statement())
	if !found || evidence.DigestText(statement) != proof.SourceSHA256() {
		return false, false
	}
	return proof.Present(), true
}

func literalStringNode(node ExprNode) (string, bool) {
	return node.Value.Text, node.Kind == ExprString && node.Provenance == LiteralProvenance && node.Value.Kind == StringValue
}
