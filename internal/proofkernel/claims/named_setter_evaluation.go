package claims

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"strings"
)

import summary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
import "github.com/prepaser/eracheck/internal/proofkernel/expr"

type ArrayDeclarationReader interface {
	LookupArrayDeclaration(string) (proofsource.ArrayDeclarationWitness, bool)
}

func CertifiesNamedSetterTarget(c ExprCertificate) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" || !VerifySourceExpression(c.Source, c) {
		return false
	}
	node := c.Nodes[c.Root]
	args, ok := nodeArgs(c, node)
	return ok && node.Kind == ExprCall && node.Symbol == "VARSETEX" &&
		validZeroDivisionCallNodeAt(c, c.Root, node) && namedSetterTargetBound(c, args)
}

func CertifiesNamedSetterRangeFailure(c ExprCertificate, limit int) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" || !VerifySourceExpression(c.Source, c) {
		return false
	}
	node := c.Nodes[c.Root]
	args, ok := nodeArgs(c, node)
	if !ok || node.Kind != ExprCall || node.Symbol != "VARSETEX" || len(args) < 4 ||
		!validZeroDivisionCallNodeAt(c, c.Root, node) || !namedSetterTargetBound(c, args) {
		return false
	}
	declaration, _ := namedSetterTargetDeclaration(c, args)
	if declaration.Size != limit {
		return false
	}
	for _, id := range args {
		if !certificatePrefixCompletes(c, id) {
			return false
		}
	}
	valueKind, known := expr.ZeroDivisionActualKind(c, args[1])
	if !known || declaration.String != (valueKind == StringValue) {
		return false
	}
	start, valid := verifyRoot(c, args[3])
	end := Constant(limit)
	if len(args) == 5 {
		var endValid bool
		end, endValid = verifyRoot(c, args[4])
		valid = valid && endValid
	}
	if !valid || !start.Constant() || !end.Constant() {
		return false
	}
	from, to := int(int32(start.Min)), int(int32(end.Min))
	return from < to && (from < 0 || to > limit)
}

func namedSetterTargetBound(c ExprCertificate, args []uint32) bool {
	_, ok := namedSetterTargetDeclaration(c, args)
	return ok
}

func namedSetterTargetDeclaration(c ExprCertificate, args []uint32) (proofsource.ArrayDeclarationWitness, bool) {
	if len(args) < 2 || len(args) > 5 || int(args[0]) >= len(c.Nodes) {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	value, valid := verifyRoot(c, args[0])
	if !valid || value.Kind != StringValue {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	name := ""
	name, validName := summary.NamedSetterTargetName(value.Text, c.NamePolicy, c.SyntaxPolicy)
	if !validName {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	reader, ok := c.EvaluationSources.(ArrayDeclarationReader)
	if !ok {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	declaration, ok := reader.LookupArrayDeclaration(name)
	if !ok || !c.NamePolicy.Equal(NameVariables, declaration.Name, name) || declaration.Dimension != 1 ||
		!proofsource.CertifiesSummaryArrayDeclarationWithPolicy(declaration) {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	command, rest := sourceCommand(declaration.Source)
	parts, valid := syntax.SplitTopLevel(rest)
	if !valid || len(parts) == 0 || command != "#DIM" && command != "#DIMS" {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	fields := strings.Fields(parts[0])
	if len(fields) == 0 || !c.NamePolicy.Equal(NameVariables, fields[len(fields)-1], name) {
		return proofsource.ArrayDeclarationWitness{}, false
	}
	for _, modifier := range fields[:len(fields)-1] {
		switch key(modifier) {
		case "GLOBAL", "SAVEDATA", "DYNAMIC", "STATIC":
		default:
			return proofsource.ArrayDeclarationWitness{}, false
		}
	}
	return declaration, true
}

func evaluatedArgumentPosition(c ExprCertificate, node ExprNode, args []uint32, index int) int {
	if index < 0 || index >= len(args) {
		return -1
	}
	for position, argument := range evaluatedCallArguments(c, node, args) {
		if argument == args[index] {
			return position
		}
	}
	return -1
}

func evaluatedCallArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	if node.Provenance == BuiltinProvenance && node.Symbol == "VARSETEX" && c.ArrayDeclarations == nil {
		if !namedSetterTargetBound(c, args) {
			if len(args) > 1 {
				return args[:1]
			}
			return args
		}
		order := expr.BuiltinArgumentOrder(node.Symbol, len(args))
		ordered := make([]uint32, 0, len(order))
		for _, index := range order {
			if index >= 0 && index < len(args) {
				ordered = append(ordered, args[index])
			}
		}
		return ordered
	}
	return expr.EvaluatedCallArguments(c, node, args)
}
