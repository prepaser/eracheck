package source

import (
	"fmt"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type variableShapeKey struct{ scope, name string }
type variableShapeIdentityKey struct{ owner, identity string }

type variableShape struct {
	constant, ambiguous, numericScalar, stringScalar, ordinaryRankOne, numericRankOne bool
	functionIdentity                                                                  string
}

// VariableShapeIndex records source declaration shape independently of initializer values.
type VariableShapeIndex struct {
	source            *Catalog
	digest            string
	names             pkpolicy.NamePolicy
	syntax            pkpolicy.SyntaxPolicy
	profile           pkvalue.EngineProfile
	shapes            map[variableShapeKey][]variableShape
	declared          map[string]bool
	ambiguous         bool
	headers           map[string][]Header
	headersByIdentity map[variableShapeIdentityKey][]Header
	shapesByIdentity  map[variableShapeKey][]variableShape
	incomplete        bool
}

// VariableShapeCapability is an opaque source-bound declaration-shape proof.
type VariableShapeCapability struct {
	index            *VariableShapeIndex
	owner, name      string
	functionIdentity string
	constant         bool
	numericScalar    bool
	stringScalar     bool
	ordinaryRankOne  bool
	numericRankOne   bool
}

func CompileVariableShapes(catalog *Catalog, names pkpolicy.NamePolicy, syntaxPolicy pkpolicy.SyntaxPolicy, profile pkvalue.EngineProfile) (*VariableShapeIndex, bool) {
	if catalog == nil || profile > pkvalue.EngineEmuera1824 || names.Revision() != catalog.PolicyRevision() {
		return nil, false
	}
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	if catalog.released || catalog.sourceDigest == "" {
		return nil, false
	}
	index := &VariableShapeIndex{
		source: catalog, digest: catalog.sourceDigest, names: names, syntax: syntaxPolicy, profile: profile,
		shapes: make(map[variableShapeKey][]variableShape), declared: make(map[string]bool), headers: catalog.headers, incomplete: catalog.incomplete,
	}
	identities := make(map[string]bool, len(catalog.files))
	arena := syntax.NewArena()
	for _, file := range catalog.files {
		if identities[file.Identity] {
			return nil, false
		}
		identities[file.Identity] = true
		joined, duplicates := joinedConditionalDeclarations(file.Lines)
		headers := make(map[int]Header, len(file.Headers))
		for _, header := range file.Headers {
			headers[header.Index] = header
		}
		scope := ""
		functionIdentity := ""
		headerOpen := false
		headerAmbiguous := false
		for lineIndex, line := range file.Lines {
			if duplicates[lineIndex] {
				continue
			}
			if joined[lineIndex] {
				line.Ambiguous = false
				line.ConditionalDepth = 0
			}
			if header, ok := headers[lineIndex]; ok {
				scope = header.Name
				functionIdentity = fmt.Sprintf("%s:%d:%s", header.File, header.Line, header.Text)
				headerOpen = true
				headerAmbiguous = false
				if header.Ambiguous || scope == "" {
					scope = "\x00ambiguous"
				}
				continue
			}
			if !line.Active && !line.Ambiguous {
				continue
			}
			text := strings.TrimSpace(line.Text)
			conditionalOnly := line.ConditionalOnly && line.Active && line.Ambiguous && line.ConditionalDepth != 0 && scope != "" && scope != "\x00ambiguous"
			if scope != "" && text != "" && !strings.HasPrefix(text, ";") && !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, "[") {
				if declarationFreeOutput(line) {
					headerOpen = false
				} else if line.Ambiguous || !line.Active || line.ConditionalDepth != 0 {
					if conditionalOnly {
						headerAmbiguous = headerAmbiguous || headerOpen
					} else {
						index.incomplete = true
					}
				} else {
					headerOpen = false
				}
			}
			command, rest := sourceCommand(line.Text)
			if (scope != "" && !headerOpen || scope == "" && !strings.HasSuffix(strings.ToLower(file.Identity), ".erh")) && (command == "#DIM" || command == "#DIMS") {
				continue
			}
			if command != "#DIM" && command != "#DIMS" {
				if line.Ambiguous && !conditionalOnly && !declarationFreeOutput(line) && !strings.HasPrefix(strings.TrimSpace(line.Text), "[") {
					index.incomplete = true
				}
				continue
			}
			before, initializer := splitTopLevelEqual(rest)
			if comment := strings.IndexByte(before, ';'); comment >= 0 {
				before = before[:comment]
			}
			fields := splitTopLevel(before, ',')
			if len(fields) == 0 {
				index.incomplete = true
				continue
			}
			head := syntax.Fields(fields[0], syntaxPolicy)
			if len(head) == 0 || scope == "\x00ambiguous" {
				index.incomplete = true
				continue
			}
			rawName := head[len(head)-1]
			name, ok := names.Normalize(pkpolicy.NameVariables, rawName)
			if !ok && index.addCultureAmbiguousDeclaration(rawName, head[:len(head)-1], scope, functionIdentity, line) {
				continue
			}
			if !ok || name == "" || strings.Contains(name, "@") {
				index.incomplete = true
				continue
			}
			arena.Reset()
			parsed, validName := syntax.Parse(arena, head[len(head)-1], names, syntaxPolicy)
			if !validName || parsed.Kind() != syntax.Identifier {
				index.incomplete = true
				continue
			}
			shape := variableShape{ambiguous: !line.Active || line.ID == 0 || line.Ambiguous || line.ConditionalDepth != 0 || headerAmbiguous, functionIdentity: functionIdentity}
			nameAmbiguous := !line.Active || line.ID == 0 || (line.Ambiguous || line.ConditionalDepth != 0) && !conditionalOnly
			if !strings.HasPrefix(strings.TrimLeft(line.Text, " \t"), command) {
				shape.ambiguous = true
			}
			if !syntaxPolicy.Effective().AllowFullWidthSpace && strings.ContainsRune(line.Text, '　') {
				shape.ambiguous = true
				nameAmbiguous = true
			}
			global := scope == ""
			modifiers := make(map[string]bool, len(head)-1)
			for _, raw := range head[:len(head)-1] {
				modifier := strings.ToUpper(raw)
				if modifiers[modifier] {
					shape.ambiguous = true
					nameAmbiguous = true
				}
				modifiers[modifier] = true
				switch modifier {
				case "CONST":
					shape.constant = true
				case "GLOBAL", "CHARADATA":
					global = true
				case "STATIC", "DYNAMIC", "SAVEDATA":
				case "REF":
					shape.ambiguous = true
				default:
					shape.ambiguous = true
					nameAmbiguous = true
				}
				if raw != modifier {
					folded, known := names.Normalize(pkpolicy.NameVariables, raw)
					if syntaxPolicy.Effective().CaseSensitive || !known || folded != modifier {
						shape.ambiguous = true
						nameAmbiguous = true
					}
				}
			}
			shape.numericScalar = command == "#DIM" && len(fields) == 1 && len(splitTopLevel(initializer, ',')) <= 1 && !modifiers["CHARADATA"] && !modifiers["REF"]
			shape.stringScalar = command == "#DIMS" && len(fields) == 1 && len(splitTopLevel(initializer, ',')) <= 1 && !modifiers["CHARADATA"] && !modifiers["REF"]
			shape.ordinaryRankOne = len(fields) <= 2 && !modifiers["CHARADATA"] && !modifiers["REF"]
			shape.numericRankOne = command == "#DIM" && shape.ordinaryRankOne
			index.declared[name] = true
			index.ambiguous = index.ambiguous || nameAmbiguous
			if global {
				index.shapes[variableShapeKey{name: name}] = append(index.shapes[variableShapeKey{name: name}], shape)
			} else {
				key := variableShapeKey{scope: scope, name: name}
				index.shapes[key] = append(index.shapes[key], shape)
			}
		}
	}
	index.headersByIdentity = make(map[variableShapeIdentityKey][]Header)
	index.shapesByIdentity = make(map[variableShapeKey][]variableShape)
	for owner, headers := range index.headers {
		if len(headers) < 2 {
			continue
		}
		for _, header := range headers {
			identity := fmt.Sprintf("%s:%d:%s", header.File, header.Line, header.Text)
			key := variableShapeIdentityKey{owner: owner, identity: identity}
			index.headersByIdentity[key] = append(index.headersByIdentity[key], header)
		}
	}
	for key, shapes := range index.shapes {
		if len(index.headers[key.scope]) < 2 {
			continue
		}
		for _, shape := range shapes {
			identityKey := variableShapeKey{scope: shape.functionIdentity, name: key.name}
			index.shapesByIdentity[identityKey] = append(index.shapesByIdentity[identityKey], shape)
		}
	}
	return index, true
}

func joinedConditionalDeclarations(lines []Line) (map[int]bool, map[int]bool) {
	joined, duplicates := map[int]bool{}, map[int]bool{}
	for start := 0; start < len(lines); start++ {
		if lines[start].ConditionalDepth != 1 {
			continue
		}
		end, selected, all, ok := conditionalDeclarationArms(lines, start, 1)
		if !ok {
			continue
		}
		for _, first := range selected {
			joined[first] = true
		}
		for _, index := range all {
			if !joined[index] {
				duplicates[index] = true
			}
		}
		start = end
	}
	return joined, duplicates
}

func conditionalDeclarationArms(lines []Line, start int, depth uint32) (int, []int, []int, bool) {
	opening := lines[start]
	text := strings.TrimSpace(opening.Text)
	if !opening.Active || !opening.Ambiguous || opening.ConditionalDepth != depth || !strings.HasPrefix(text, "[IF_") || !strings.HasSuffix(text, "]") {
		return 0, nil, nil, false
	}
	arms := [][]int{{}}
	var all []int
	hasElse := false
	for at := start + 1; at < len(lines); at++ {
		line := lines[at]
		text := strings.TrimSpace(line.Text)
		isElseIf := strings.HasPrefix(text, "[ELSEIF_") && strings.HasSuffix(text, "]")
		if (text == "[ELSE]" || isElseIf) && line.Active && line.Ambiguous && line.ConditionalDepth == depth && !hasElse {
			hasElse = text == "[ELSE]"
			arms = append(arms, nil)
			continue
		}
		if text == "[ENDIF]" && line.Active && line.Ambiguous && line.ConditionalDepth+1 == depth && hasElse {
			for _, arm := range arms[1:] {
				if len(arm) != len(arms[0]) {
					return 0, nil, nil, false
				}
				for i, first := range arms[0] {
					if strings.TrimSpace(lines[first].Text) != strings.TrimSpace(lines[arm[i]].Text) {
						return 0, nil, nil, false
					}
				}
			}
			return at, arms[0], all, true
		}
		if strings.HasPrefix(text, "[IF_") && line.ConditionalDepth == depth+1 {
			end, selected, nested, ok := conditionalDeclarationArms(lines, at, depth+1)
			if !ok {
				return 0, nil, nil, false
			}
			arms[len(arms)-1] = append(arms[len(arms)-1], selected...)
			all = append(all, nested...)
			at = end
			continue
		}
		command, _ := sourceCommand(text)
		if !line.Active || !line.ConditionalOnly || line.ConditionalDepth != depth || line.ID == 0 || (command != "#DIM" && command != "#DIMS") {
			return 0, nil, nil, false
		}
		arms[len(arms)-1] = append(arms[len(arms)-1], at)
		all = append(all, at)
	}
	return 0, nil, nil, false
}

// Only ASCII names with the known Turkish-I ambiguity can be enumerated.
// An uncertain declaration shadows each possible spelling within its scope.
func (c *VariableShapeIndex) addCultureAmbiguousDeclaration(raw string, modifiers []string, owner, identity string, line Line) bool {
	if !line.Active || line.ConditionalDepth != 0 {
		return false
	}
	for i, ch := range raw {
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch == '_' || i > 0 && ch >= '0' && ch <= '9') {
			return false
		}
	}
	aliases := c.names.DefinitionAliases(raw)
	if len(aliases) == 0 {
		return false
	}
	global := owner == ""
	seen := map[string]bool{}
	for _, token := range modifiers {
		modifier := token
		if !c.syntax.Effective().CaseSensitive {
			folded, known := c.names.Normalize(pkpolicy.NameVariables, token)
			if known {
				modifier = folded
			} else {
				possible := c.names.DefinitionAliases(token)
				if len(possible) == 0 {
					return false
				}
				aliases = append(aliases, possible...)
				modifier = strings.ToUpper(token)
			}
		}
		if seen[modifier] {
			return false
		}
		seen[modifier] = true
		switch modifier {
		case "GLOBAL", "CHARADATA":
			if !global && modifier != token {
				return false
			}
			global = true
		case "CONST", "STATIC", "DYNAMIC", "SAVEDATA", "REF":
		default:
			return false
		}
	}
	c.ambiguous = c.ambiguous || line.Ambiguous || line.ID == 0
	for _, name := range aliases {
		c.declared[name] = true
		key := variableShapeKey{name: name}
		if !global {
			key.scope = owner
		}
		c.shapes[key] = append(c.shapes[key], variableShape{ambiguous: true, functionIdentity: identity})
	}
	return true
}

func (c *VariableShapeIndex) Lookup(owner, name string) (VariableShapeCapability, bool) {
	return c.LookupAt(owner, name, "")
}

func (c *VariableShapeIndex) LookupAt(owner, name, identity string) (VariableShapeCapability, bool) {
	if c == nil || c.source == nil || c.incomplete || c.source.SourceDigest() != c.digest || strings.Contains(name, "@") {
		return VariableShapeCapability{}, false
	}
	ownerDefinition, definitionOK := c.names.NormalizeDefinition(pkpolicy.NameFunctions, owner)
	owner, ownerOK := c.names.Normalize(pkpolicy.NameFunctions, owner)
	name, nameOK := c.names.Normalize(pkpolicy.NameVariables, name)
	if !ownerOK || !definitionOK || owner != ownerDefinition || owner == "" || !nameOK || name == "" {
		return VariableShapeCapability{}, false
	}
	headers := c.headers[owner]
	matchedHeaders := headers
	if identity != "" && len(headers) > 1 {
		matchedHeaders = c.headersByIdentity[variableShapeIdentityKey{owner: owner, identity: identity}]
	}
	if len(matchedHeaders) != 1 {
		return VariableShapeCapability{}, false
	}
	header := matchedHeaders[0]
	actualIdentity := fmt.Sprintf("%s:%d:%s", header.File, header.Line, header.Text)
	if header.Ambiguous || header.ID == 0 || header.Line == 0 || header.File == "" || identity != "" && identity != actualIdentity {
		return VariableShapeCapability{}, false
	}
	identity = actualIdentity
	shapes, globals := c.scopedShapes(owner, name, identity)
	if len(shapes) == 0 {
		shapes = globals
	}
	if len(shapes) != 1 || shapes[0].ambiguous {
		return VariableShapeCapability{}, false
	}
	return VariableShapeCapability{
		index: c, owner: owner, name: name, constant: shapes[0].constant, numericScalar: shapes[0].numericScalar, stringScalar: shapes[0].stringScalar, ordinaryRankOne: shapes[0].ordinaryRankOne, numericRankOne: shapes[0].numericRankOne,
		functionIdentity: identity,
	}, true
}

func (c *VariableShapeIndex) NoSourceDeclaration(name string) bool {
	if c == nil || c.source == nil || c.incomplete || c.ambiguous || c.source.SourceDigest() != c.digest || strings.Contains(name, "@") || !c.names.ForSourceNamesKnown() {
		return false
	}
	canonical, ok := c.names.Normalize(pkpolicy.NameVariables, name)
	if !ok || canonical == "" {
		return false
	}
	return !c.declared[canonical]
}

// NoVisibleDeclarationAt proves absence in the authenticated caller and global scope.
func (c *VariableShapeIndex) NoVisibleDeclarationAt(owner, name, identity string) bool {
	private, global, valid := c.declarationsAt(owner, name, identity)
	return valid && !private && !global
}

func (c *VariableShapeIndex) NoPrivateDeclarationAt(owner, name, identity string) bool {
	private, _, valid := c.declarationsAt(owner, name, identity)
	return valid && !private
}

func (c *VariableShapeIndex) declarationsAt(owner, name, identity string) (bool, bool, bool) {
	if c == nil || c.source == nil || c.incomplete || c.ambiguous || c.source.SourceDigest() != c.digest ||
		strings.Contains(name, "@") || !c.names.ForSourceNamesKnown() || identity == "" {
		return false, false, false
	}
	definition, definitionOK := c.names.NormalizeDefinition(pkpolicy.NameFunctions, owner)
	owner, ownerOK := c.names.Normalize(pkpolicy.NameFunctions, owner)
	name, nameOK := c.names.Normalize(pkpolicy.NameVariables, name)
	if !ownerOK || !definitionOK || owner != definition || owner == "" || !nameOK || name == "" {
		return false, false, false
	}
	headers := c.headers[owner]
	if len(headers) > 1 {
		headers = c.headersByIdentity[variableShapeIdentityKey{owner: owner, identity: identity}]
	}
	if len(headers) != 1 || headers[0].Ambiguous || headers[0].ID == 0 ||
		fmt.Sprintf("%s:%d:%s", headers[0].File, headers[0].Line, headers[0].Text) != identity {
		return false, false, false
	}
	locals, globals := c.scopedShapes(owner, name, identity)
	return len(locals) != 0, len(globals) != 0, true
}

func (c *VariableShapeIndex) scopedShapes(owner, name, identity string) ([]variableShape, []variableShape) {
	locals := c.shapes[variableShapeKey{scope: owner, name: name}]
	if len(c.headers[owner]) > 1 {
		locals = c.shapesByIdentity[variableShapeKey{scope: identity, name: name}]
	}
	return locals, c.shapes[variableShapeKey{name: name}]
}

func (c VariableShapeCapability) ValidFor(owner, name, nameRevision, syntaxRevision string, profile pkvalue.EngineProfile) bool {
	if c.index == nil || c.index.names.Revision() != nameRevision || c.index.syntax.Revision() != syntaxRevision || c.index.profile != profile {
		return false
	}
	current, ok := c.index.LookupAt(owner, name, c.functionIdentity)
	return ok && current.owner == c.owner && current.name == c.name && current.constant == c.constant && current.numericScalar == c.numericScalar && current.stringScalar == c.stringScalar && current.ordinaryRankOne == c.ordinaryRankOne && current.numericRankOne == c.numericRankOne && current.functionIdentity == c.functionIdentity
}

func (c VariableShapeCapability) IsConstant() bool {
	return c.index != nil && c.constant && c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile)
}

// ReadBinding distinguishes a runtime read from a constant with an unknown initializer.
func (c VariableShapeCapability) ReadBinding() (constant pkvalue.Value, mutable bool) {
	if c.index == nil || !c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile) {
		return pkvalue.Unknown(), false
	}
	if !c.constant {
		return pkvalue.Unknown(), true
	}
	locals, globals := c.index.scopedShapes(c.owner, c.name, c.functionIdentity)
	scope := ""
	if len(locals) != 0 {
		if len(globals) != 0 || len(c.index.headers[c.owner]) != 1 {
			return pkvalue.Unknown(), false
		}
		scope = c.owner
	}
	decls := c.index.source.Declarations(DeclarationConst, scope, c.name)
	if len(decls) != 1 || decls[0].Ambiguous {
		return pkvalue.Unknown(), false
	}
	return decls[0].Value, false
}

func (c VariableShapeCapability) IsOrdinaryRankOne() bool {
	return c.index != nil && c.ordinaryRankOne && c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile)
}

func (c VariableShapeCapability) IsNumericRankOne() bool {
	return c.index != nil && c.numericRankOne && c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile)
}

func (c VariableShapeCapability) IsNumericScalar() bool {
	return c.index != nil && c.numericScalar && c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile)
}
func (c VariableShapeCapability) IsStringScalar() bool {
	return c.index != nil && c.stringScalar && c.ValidFor(c.owner, c.name, c.index.names.Revision(), c.index.syntax.Revision(), c.index.profile)
}
func (c VariableShapeCapability) CatalogDigest() string {
	if c.index == nil || c.index.source.SourceDigest() != c.index.digest {
		return ""
	}
	return c.index.digest
}
func (c VariableShapeCapability) FunctionIdentity() string {
	if c.CatalogDigest() == "" {
		return ""
	}
	return c.functionIdentity
}
