package claims

import (
	"maps"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type ArrayIndexWitness struct {
	Array     string
	Dimension int
	Index     ExprCertificate
}

// Runtime array extents are trusted loader inputs, copied into this catalog.
type VariableSizeCatalog struct {
	bounds       map[string][]int
	unavailable  map[string]bool
	availability bool
	boundsKnown  bool
}

func NewVariableSizeCatalog(bounds map[string][]int) VariableSizeCatalog {
	copyBounds := make(map[string][]int, len(bounds))
	for name, dimensions := range bounds {
		copyBounds[name] = append([]int(nil), dimensions...)
	}
	return VariableSizeCatalog{bounds: copyBounds}
}

func NewVariableSizeCatalogWithAvailability(bounds map[string][]int, forbidden, unknown map[string]bool) VariableSizeCatalog {
	catalog := NewVariableSizeCatalog(VariableSizesWithDefaults(bounds, forbidden, unknown))
	catalog.unavailable = make(map[string]bool, len(forbidden)+len(unknown))
	maps.Copy(catalog.unavailable, forbidden)
	for name, uncertain := range unknown {
		catalog.unavailable[name] = catalog.unavailable[name] || uncertain
	}
	catalog.availability = true
	catalog.boundsKnown = bounds != nil
	return catalog
}

func VariableSizesWithDefaults(bounds map[string][]int, forbidden, unknown map[string]bool) map[string][]int {
	if bounds == nil {
		return nil
	}
	result := maps.Clone(bounds)
	for name, size := range map[string]int{
		"ABL": 100, "EXP": 100, "TALENT": 1000, "MARK": 100, "BASE": 100,
		"SOURCE": 100, "EX": 100, "EQUIP": 100, "TEQUIP": 100, "CFLAG": 1000,
		"TCVAR": 100, "CSTR": 100, "STAIN": 100,
		"FLAG": 10000, "TFLAG": 1000,
	} {
		nameTable := name + "NAME"
		if _, explicit := bounds[name]; explicit || forbidden[name] || unknown[name] {
			continue
		}
		if _, explicit := bounds[nameTable]; explicit || forbidden[nameTable] || unknown[nameTable] {
			continue
		}
		result[name] = []int{size}
	}
	return result
}

func (c VariableSizeCatalog) resultsArraySize() (int, bool) {
	if !c.availability || !c.boundsKnown {
		return 0, false
	}
	return contracts.ResultsArraySize(c.bounds, c.unavailable, nil)
}

func (c VariableSizeCatalog) systemAvailable(name string, policy NamePolicy) bool {
	name, ok := policy.Normalize(NameVariables, name)
	if !ok || !c.availability || c.unavailable[name] {
		return false
	}
	dimensions, known := c.bounds[name]
	return !known || len(dimensions) == 1 && dimensions[0] > 0
}

func (c VariableSizeCatalog) SystemSlotAvailable(name string, policy NamePolicy) bool {
	return c.boundsKnown && c.systemAvailable(name, policy)
}

func (c VariableSizeCatalog) lookup(name string, policy NamePolicy) ([]int, bool) {
	canonical, ok := policy.Normalize(NameVariables, name)
	if !ok {
		return nil, false
	}
	dimensions, ok := c.bounds[canonical]
	return dimensions, ok
}

func (c VariableSizeCatalog) Dimensions(name string, policy NamePolicy) ([]int, bool) {
	dimensions, ok := c.lookup(name, policy)
	return append([]int(nil), dimensions...), ok
}

func CertifiesEvaluatedArrayIndexWithDeclaration(expression ExprCertificate, witness ArrayIndexWitness, declaration proofsource.ArrayDeclarationWitness, generated bool, catalog VariableSizeCatalog, declarationDimension, limit int) bool {
	return certifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, generated, catalog, declarationDimension, limit, true)
}

func CertifiesDirectArrayIndexWithDeclaration(expression ExprCertificate, witness ArrayIndexWitness, declaration proofsource.ArrayDeclarationWitness, dimension, limit int) bool {
	return expression.Root != 0 && int(expression.Root) < len(expression.Nodes) && expression.Nodes[expression.Root].Kind == ExprArray &&
		certifiesEvaluatedArrayIndexWithDeclaration(expression, witness, declaration, false, VariableSizeCatalog{}, dimension, limit, false)
}

func certifiesEvaluatedArrayIndexWithDeclaration(expression ExprCertificate, witness ArrayIndexWitness, declaration proofsource.ArrayDeclarationWitness, generated bool, catalog VariableSizeCatalog, declarationDimension, limit int, reduce bool) bool {
	if limit <= 0 {
		return false
	}
	policy := expression.NamePolicy.Effective()
	if declaration.Source == "" {
		if !generated || !CertifiesGeneratedArrayIndexDeclaration(witness.Array, declarationDimension, limit, policy, catalog) {
			return false
		}
	} else {
		if !proofsource.CertifiesArrayValueDeclaration(declaration, policy) || !policy.Equal(NameVariables, declaration.Name, witness.Array) {
			return false
		}
		if declarationDimension < 0 {
			return false
		}
		dimensions := declarationDimensions(declaration)
		if declarationDimension >= len(dimensions) || dimensions[declarationDimension] != limit {
			return false
		}
	}
	if declarationDimension < 0 {
		return false
	}
	if !certifiesArrayIndex(expression, witness, reduce) {
		return false
	}
	return certifiesArrayDeclarationDimension(expression, witness, declaration, generated, declarationDimension)
}

// Character selectors occupy an expression argument but are not array axes.
func certifiesArrayDeclarationDimension(expression ExprCertificate, witness ArrayIndexWitness, declaration proofsource.ArrayDeclarationWitness, generated bool, declarationDimension int) bool {
	if declarationDimension < 0 {
		return false
	}
	policy := expression.NamePolicy.Effective()
	rank := len(declarationDimensions(declaration))
	character := declaration.CharacterData
	if declaration.Source == "" {
		name, ok := policy.Normalize(NameVariables, witness.Array)
		if !ok {
			return false
		}
		var systemCharacter bool
		rank, systemCharacter, ok = engine.SystemArrayShape(name, policy)
		if !generated || !ok {
			return false
		}
		character = systemCharacter
	}
	if declarationDimension >= rank {
		return false
	}
	matched := false
	for _, node := range expression.Nodes {
		if node.Kind != ExprArray || !policy.Equal(NameVariables, node.Symbol, witness.Array) {
			continue
		}
		children, ok := nodeArgs(expression, node)
		if !ok || witness.Dimension >= len(children) ||
			!sameCertificateExpressionAcross(expression, children[witness.Dimension], witness.Index, witness.Index.Root) {
			continue
		}
		matched = true
		offset, ok := arraySelectorOffset(len(children), rank, character)
		if !ok || witness.Dimension != declarationDimension+offset {
			return false
		}
	}
	return matched
}

func arraySelectorOffset(argumentCount, rank int, character bool) (int, bool) {
	if rank <= 0 {
		return 0, false
	}
	if argumentCount == rank {
		return 0, true
	}
	if character && argumentCount == rank+1 {
		return 1, true
	}
	return 0, false
}

func CertifiesGeneratedArrayIndexDeclaration(name string, dimension, limit int, policy NamePolicy, catalog VariableSizeCatalog) bool {
	if name == "" || dimension < 0 || limit <= 0 {
		return false
	}
	name, ok := policy.Normalize(NameVariables, name)
	if !ok {
		return false
	}
	rank, _, ok := engine.SystemArrayShape(name, policy)
	if !ok || dimension >= rank {
		return false
	}
	dimensions, found := catalog.lookup(name, policy)
	return found && len(dimensions) == rank && dimension < len(dimensions) && dimensions[dimension] == limit
}

func CertifiesEvaluatedArrayIndex(expression ExprCertificate, witness ArrayIndexWitness) bool {
	return certifiesArrayIndex(expression, witness, true)
}

func certifiesArrayIndex(expression ExprCertificate, witness ArrayIndexWitness, reduce bool) bool {
	if witness.Array == "" || witness.Dimension < 0 {
		return false
	}
	if expression.Source != "" {
		constructs := expr.CertifiesUnreducedExpressionConstruction
		if reduce {
			constructs = expr.CertifiesExpressionConstruction
		}
		if !constructs(expression) {
			return false
		}
	} else if _, ok := Verify(expression); !ok {
		return false
	}
	if _, ok := Verify(witness.Index); !ok {
		return false
	}
	visiting := make([]bool, len(expression.Nodes))
	return certifiesEvaluatedArrayIndex(expression, expression.Root, witness, visiting)
}

func CertifiesSourceOmittedCallArgument(expression ExprCertificate, name string, index int) bool {
	id := expression.Root
	if expression.Source == "" || index < 0 || id == 0 || int(id) >= len(expression.Nodes) ||
		!VerifySourceExpression(expression.Source, expression) {
		return false
	}
	call := expression.Nodes[id]
	args, ok := nodeArgs(expression, call)
	return ok && call.Kind == ExprCall && key(call.Symbol) == key(name) &&
		validZeroDivisionCallNodeAt(expression, id, call) && (index >= len(args) || args[index] == 0)
}

func CertifiesSourceCallArgument(expression ExprCertificate, name string, index int, argument ExprCertificate) bool {
	if expression.Source == "" || name == "" || index < 0 {
		return false
	}
	if !VerifySourceExpression(expression.Source, expression) {
		return false
	}
	if _, ok := Verify(argument); !ok {
		return false
	}
	return certifiesCallArgument(expression, expression.Root, name, index, argument, make([]bool, len(expression.Nodes)))
}

func certifiesCallArgument(expression ExprCertificate, id uint32, name string, index int, argument ExprCertificate, visiting []bool) bool {
	if id == 0 || int(id) >= len(expression.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := expression.Nodes[id]
	children, ok := nodeArgs(expression, node)
	if !ok {
		return false
	}
	if node.Kind == ExprCall && key(node.Symbol) == key(name) && index < len(children) &&
		sameCertificateExpressionAcross(expression, children[index], argument, argument.Root) {
		if !validZeroDivisionCallNodeAt(expression, id, node) {
			return false
		}
		evaluated := evaluatedCallArguments(expression, node, children)
		position := evaluatedArgumentPosition(expression, node, children, index)
		if position < 0 || position >= len(evaluated) {
			return false
		}
		for _, child := range evaluated[:position] {
			if !certificatePrefixCompletes(expression, child) {
				return false
			}
		}
		return true
	}
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		return certifiesCallArgument(expression, node.Left, name, index, argument, visiting)
	case ExprBinary:
		if node.Symbol == "/" || node.Symbol == "%" {
			return certifiesCallArgument(expression, node.Right, name, index, argument, visiting) ||
				expr.CertificateDivisorAllowsNumerator(expression, node) && certifiesCallArgument(expression, node.Left, name, index, argument, visiting)
		}
		return certifiesCallArgument(expression, node.Left, name, index, argument, visiting) ||
			certificatePrefixCompletes(expression, node.Left) && binaryRightAlwaysEvaluated(expression, node) && certifiesCallArgument(expression, node.Right, name, index, argument, visiting)
	case ExprConditional:
		if certifiesCallArgument(expression, node.Left, name, index, argument, visiting) {
			return true
		}
		condition, valid := verifyRoot(expression, node.Left)
		if !valid || !condition.Constant() || !certificatePrefixCompletes(expression, node.Left) {
			return false
		}
		selected := node.Third
		if condition.Min != 0 {
			selected = node.Right
		}
		return certifiesCallArgument(expression, selected, name, index, argument, visiting)
	}
	if node.Kind == ExprCall {
		if !validZeroDivisionCallNodeAt(expression, id, node) {
			return false
		}
		children = evaluatedCallArguments(expression, node, children)
	}
	for _, child := range children {
		if certifiesCallArgument(expression, child, name, index, argument, visiting) {
			return true
		}
		if !certificatePrefixCompletes(expression, child) {
			return false
		}
	}
	return false
}

func certifiesEvaluatedArrayIndex(c ExprCertificate, id uint32, witness ArrayIndexWitness, visiting []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	children, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	if node.Kind == ExprArray && node.Symbol == witness.Array && witness.Dimension < len(children) &&
		sameCertificateExpressionAcross(c, children[witness.Dimension], witness.Index, witness.Index.Root) {
		for _, child := range children[:witness.Dimension] {
			if !certificatePrefixCompletes(c, child) {
				return false
			}
		}
		return true
	}
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		return certifiesEvaluatedArrayIndex(c, node.Left, witness, visiting)
	case ExprBinary:
		return certifiesBinaryArrayIndex(c, node, witness, visiting)
	case ExprConditional:
		return certifiesConditionalArrayIndex(c, node, witness, visiting)
	case ExprCall:
		if !validZeroDivisionCallNodeAt(c, id, node) {
			return false
		}
		children = evaluatedCallArguments(c, node, children)
	}
	for _, child := range children {
		if certifiesEvaluatedArrayIndex(c, child, witness, visiting) {
			return true
		}
		if !certificatePrefixCompletes(c, child) {
			return false
		}
	}
	return false
}

func certifiesBinaryArrayIndex(c ExprCertificate, node ExprNode, witness ArrayIndexWitness, visiting []bool) bool {
	if node.Symbol == "/" || node.Symbol == "%" {
		return certifiesEvaluatedArrayIndex(c, node.Right, witness, visiting) ||
			expr.CertificateDivisorAllowsNumerator(c, node) && certifiesEvaluatedArrayIndex(c, node.Left, witness, visiting)
	}
	return certifiesEvaluatedArrayIndex(c, node.Left, witness, visiting) ||
		certificatePrefixCompletes(c, node.Left) && binaryRightAlwaysEvaluated(c, node) && certifiesEvaluatedArrayIndex(c, node.Right, witness, visiting)
}

func certifiesConditionalArrayIndex(c ExprCertificate, node ExprNode, witness ArrayIndexWitness, visiting []bool) bool {
	if certifiesEvaluatedArrayIndex(c, node.Left, witness, visiting) {
		return true
	}
	condition, valid := verifyRoot(c, node.Left)
	if !valid || !condition.Constant() || !certificatePrefixCompletes(c, node.Left) {
		return false
	}
	selected := node.Third
	if condition.Min != 0 {
		selected = node.Right
	}
	return certifiesEvaluatedArrayIndex(c, selected, witness, visiting)
}

func binaryRightAlwaysEvaluated(c ExprCertificate, node ExprNode) bool {
	plan := contracts.BinaryFor(node.Symbol)
	if !plan.Lazy {
		return true
	}
	left, valid := verifyRoot(c, node.Left)
	return valid && plan.RequiresRight(expr.Truth(left))
}
