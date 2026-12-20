package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/resource"
)

type DataTableOptionsProof = evidence.DataTableColumnProof

func CertifyDataTableOptionsColumn(certificate CFGCertificate, at int, owner string, statement uint32, table, column expr.ExprCertificate, defaults []expr.ExprCertificate, target string, previous Value, reduced bool, cached *DataTableColumnOutputVerifier) (DataTableOptionsProof, Value, bool) {
	if !DataTableOptionsNumericColumnReached(certificate, at, owner, uint64(statement), table, column, reduced, cached) {
		return DataTableOptionsProof{}, Value{}, false
	}
	tableValue, keyOK := expr.Verify(table)
	columnValue, nameOK := expr.Verify(column)
	if !keyOK || !nameOK || tableValue.Kind != expr.StringValue || columnValue.Kind != expr.StringValue ||
		tableValue.Text == "" || columnValue.Text == "" || !previous.Constant() {
		return DataTableOptionsProof{}, Value{}, false
	}
	key, name := tableValue.Text, columnValue.Text
	initialFound := false
	for _, operand := range defaults {
		for _, node := range operand.Nodes {
			if node.Kind == expr.ExprFact && certificate.NamePolicy.Equal(NameVariables, node.Symbol, target) {
				if !node.Present || node.Value != previous {
					return DataTableOptionsProof{}, Value{}, false
				}
				initialFound = true
			}
		}
	}
	if !initialFound {
		return DataTableOptionsProof{}, Value{}, false
	}
	outcome := replayOrderedDataTableDefaults(defaults, statement)
	if outcome.Completion != expr.CompletionNormal {
		return DataTableOptionsProof{}, Value{}, false
	}
	var next Value
	found := false
	for name, value := range outcome.Writes {
		if certificate.NamePolicy.Equal(NameVariables, name, target) {
			next, found = value, true
		}
	}
	if !found || !next.Constant() {
		return DataTableOptionsProof{}, Value{}, false
	}
	proof, ok := evidence.IssueDataTableColumnProof(evidence.DataTableColumnProofInput{
		SourceSHA256: evidence.DigestText(certificate.Nodes[at].Source), ExpressionSHA256: evidence.DataTableOptionsWriteDigest(target, previous.Min, next.Min),
		CatalogDigest: certificate.Authority.SourceDigest(), FunctionIdentity: certificate.FunctionIdentity,
		PolicyRevision: certificate.NamePolicy.Revision(), SyntaxRevision: certificate.SyntaxPolicy.Revision(),
		Profile: uint8(certificate.Profile), Statement: statement, Node: 1, Key: key, Column: name, Present: true,
	})
	return proof, next, ok
}

func DataTableOptionsLiteralNumericName(proof expr.ExprCertificate, reduced bool) bool {
	if proof.Profile != EngineEmueraEM || proof.Root == 0 || int(proof.Root) >= len(proof.Nodes) ||
		!expr.VerifySourceExpression(proof.Source, proof) {
		return false
	}
	root := proof.Root
	for proof.Nodes[root].Kind == expr.ExprUnary && proof.Nodes[root].Symbol == "+" {
		root = proof.Nodes[root].Left
		if root == 0 || int(root) >= len(proof.Nodes) {
			return false
		}
	}
	if proof.Nodes[root].Kind != expr.ExprInteger && (!reduced || !expr.CertifiesLiteralReduction(proof)) {
		return false
	}
	value, ok := expr.Verify(proof)
	return ok && value.Kind == expr.IntegerValue && value.Constant()
}

func dataTableOptionsBoundNames(certificate CFGCertificate, owner string, args []string, table, column expr.ExprCertificate, reduced bool) (string, string, bool) {
	if len(args) < 2 {
		return "", "", false
	}
	values := [2]string{}
	for i, proof := range []expr.ExprCertificate{table, column} {
		if proof.FunctionOwner != owner || proof.Profile != certificate.Profile || proof.NamePolicy.Revision() != certificate.NamePolicy.Revision() || proof.SyntaxPolicy.Revision() != certificate.SyntaxPolicy.Revision() ||
			!expr.VerifySourceExpression(args[i], proof) || !expr.CertificatePrefixCompletes(proof, proof.Root) {
			return "", "", false
		}
		value, ok := expr.Verify(proof)
		if ok && value.Kind == expr.IntegerValue && DataTableOptionsLiteralNumericName(proof, reduced) {
			continue
		}
		if !ok || value.Kind != expr.StringValue {
			return "", "", false
		}
		values[i] = value.Text
	}
	return values[0], values[1], true
}

func (v *DataTableColumnOutputVerifier) OptionsMissingColumn(at int, table, columnProof expr.ExprCertificate, reduced bool) bool {
	if v == nil || v.certificate.Authority == nil || !v.certificate.Authority.Valid() ||
		!v.catalog.HasPrivateSnapshot() && !v.catalog.SnapshotCurrent() || at < 0 || at >= len(v.operations) {
		return false
	}
	command, raw := sourceCommandWithPolicy(strings.TrimSpace(v.certificate.Nodes[at].Source), v.certificate.SyntaxPolicy)
	if command != "DT_COLUMN_OPTIONS" {
		return false
	}
	args, ok := mutation.ArgumentsWithOmitted(raw)
	if !ok || !dataTableOptionsArguments(args, v.certificate.SyntaxPolicy) {
		return false
	}
	key, column, known := dataTableOptionsBoundNames(v.certificate, v.owner, args, table, columnProof, reduced)
	if !known || !v.created[key] {
		return false
	}
	schema := v.schemaAt(key, at)
	return schema.kind == dataTableSchemaPresent && (column == "" || v.dataTableColumnDefinitelyAbsent(schema, column))
}

func (v *DataTableColumnOutputVerifier) OptionsNumericID(at int, table, columnProof expr.ExprCertificate, reduced bool) bool {
	if v == nil || v.certificate.Authority == nil || !v.certificate.Authority.Valid() ||
		!v.catalog.HasPrivateSnapshot() && !v.catalog.SnapshotCurrent() || at < 0 || at >= len(v.operations) {
		return false
	}
	command, raw := sourceCommandWithPolicy(strings.TrimSpace(v.certificate.Nodes[at].Source), v.certificate.SyntaxPolicy)
	args, ok := mutation.ArgumentsWithOmitted(raw)
	if command != "DT_COLUMN_OPTIONS" || !ok || !dataTableOptionsArguments(args, v.certificate.SyntaxPolicy) {
		return false
	}
	key, column, known := dataTableOptionsBoundNames(v.certificate, v.owner, args, table, columnProof, reduced)
	if !known || !strings.EqualFold(column, "id") || !v.created[key] {
		return false
	}
	schema := v.schemaAt(key, at)
	return schema.kind == dataTableSchemaPresent && len(schema.names) > 0 && schema.names[0]&1 != 0
}

func dataTableOptionsArguments(args []string, syntaxPolicy SyntaxPolicy) bool {
	return resource.DataTableOptionsArguments(args, syntaxPolicy)
}
