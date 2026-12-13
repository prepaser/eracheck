package lineage

import (
	"strings"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func runtimeMapGetKeysPreservesFact(w RuntimeStatementPreservationWitness, fact string, contract Contract) bool {
	if w.Profile != EngineEmueraEM || contract.Disposition != "modeled" || contract.Effect != "engine" || contract.Transfer != "map-getkeys" {
		return false
	}
	left, right, _, assigned := summarySourceAssignmentParts(w.Source)
	if !assigned || !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceIdentifier
	}) {
		return false
	}
	return withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceCall || !w.NamePolicy.Equal(NameFunctions, expression.symbol(), "MAP_GETKEYS") || node.count < 1 || node.count > 3 || summaryExpressionCallCount(expression) != 1 {
			return false
		}
		if _, ok := verifierContractForCall("MAP_GETKEYS", VerifierMethodKind, w.Profile, int(node.count)); !ok || expression.arg(0).node().kind != sourceString {
			return false
		}
		factBase, array := runtimeFactArrayBase(fact)
		if !array {
			factBase = fact
		}
		stringFact, known := runtimeMutationDeclarationStringWithPolicy(factBase, w.Declarations, w.NamePolicy)
		if !known {
			return false
		}
		if node.count == 1 {
			return true
		}
		flag, known := evalCompactSourceConstant(expression.arg(int(node.count) - 1))
		disabled := known && flag.Constant() && flag.Kind == IntegerValue && flag.Min == 0
		var target string
		var ref bool
		if node.count == 3 {
			var ok bool
			target, ref, ok = runtimeMapGetKeysOutput(w, expression.arg(1))
			if !ok {
				return false
			}
		}
		if disabled {
			return true
		}
		if factBase == "RESULT" || factBase == "RESULTS" && node.count == 2 {
			return false
		}
		if node.count == 2 || !stringFact {
			return true
		}
		return !ref && target != factBase
	})
}

func runtimeMapGetKeysOutput(w RuntimeStatementPreservationWitness, expression summaryExprRef) (string, bool, bool) {
	if !expression.valid() || expression.node().kind != sourceIdentifier && expression.node().kind != sourceArray {
		return "", false, false
	}
	name, known := w.NamePolicy.Normalize(NameVariables, expression.symbol())
	if !known || name == "" {
		return "", false, false
	}
	var declaration string
	for _, candidate := range w.Declarations {
		if !w.NamePolicy.Equal(NameVariables, candidate.Name, name) {
			continue
		}
		if declaration != "" {
			return "", false, false
		}
		declaration = candidate.Source
	}
	if declaration == "" {
		builtin, ok := runtimeMutationSystemContractWithPolicy(name, w.NamePolicy)
		return name, false, ok && builtin.stringValue && builtin.writable && builtin.rank == 1 && builtin.storage != systemVariableCharacter
	}
	if _, builtin := runtimeMutationSystemContractWithPolicy(name, w.NamePolicy); builtin {
		return "", false, false
	}
	command, operands := sourceCommandWithPolicy(declaration, w.SyntaxPolicy)
	if command != "#DIMS" {
		return "", false, false
	}
	if index := sourceTopLevelEqual(operands); index >= 0 {
		operands = operands[:index]
	}
	parts, ok := runtimeMutationArguments(operands)
	if !ok || len(parts) != 2 {
		return "", false, false
	}
	fields := sourceSyntaxFields(parts[0])
	ref := len(fields) == 2 && key(fields[0]) == "REF"
	if len(fields) != 1 && !ref || !w.NamePolicy.Equal(NameVariables, fields[len(fields)-1], name) {
		return "", false, false
	}
	var size Value
	if !withSourceExpressionNamePolicy(parts[1], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		value, ok := evalCompactSourceConstant(expression)
		size = value
		return ok && value.Constant() && value.Kind == IntegerValue
	}) {
		return "", false, false
	}
	if ref {
		return name, true, size.Min == 0
	}
	return name, false, size.Min > 0 && size.Min <= 1000000
}

// runtimeOutputWait reports output variants that suspend for input.  The
// suffix is part of the command name, so a raw argument does not hide a wait
// effect from the preservation proof.
func runtimeOutputWait(command string) bool {
	return pkcontracts.ExecutionFor(key(command)).Wait
}

func runtimeFormattedOutput(command string) bool {
	return formattedOutput(key(command))
}

// runtimeOutputContractProves checks the generated command contracts for both
// supported runtimes.  This intentionally reads the overload table rather
// than trusting the joined metadata used by the caller: a drifted or
// partially-known runtime contract must not publish a preservation result.
func runtimeOutputContractProves(command string, contract Contract) bool {
	if contract.Disposition != "modeled" || contract.Effect != "engine" ||
		contract.Result != ResultVoid || contract.Transfer != "none" ||
		len(contract.MutationTargets) != 0 {
		return false
	}
	variants := LookupVerifierContracts(command, VerifierCommandKind)
	if len(variants) == 0 {
		return false
	}
	for _, variant := range variants {
		c := variant.Contract
		if c.Disposition != "modeled" || c.Effect != "engine" ||
			c.Result != ResultVoid || c.Transfer != "none" ||
			len(c.MutationTargets) != 0 ||
			!variant.Availability.KnownEmueraEM || !variant.Availability.EmueraEM ||
			!variant.Availability.Known1824 || !variant.Availability.Emuera1824 {
			return false
		}
	}
	return true
}

func runtimeOutputPreservesFact(command string, fact string, contract Contract) bool {
	if !runtimeOutputContractProves(command, contract) {
		return false
	}
	switch canonicalRuntimeFactLineage(fact) {
	case "RESULT":
		return runtimePlainPrint(command) && !runtimeOutputWait(command)
	case "TARGET":
		return runtimePlainPrint(command) || runtimeFormattedOutput(command)
	default:
		return false
	}
}

func runtimeOutputSelectorMethodPreserves(source, fact string, contract Contract) bool {
	command, _ := sourceCommand(source)
	return fact == "TARGET" && runtimeFormattedOutput(command) && contract.Disposition == "modeled" &&
		contract.Effect == "pure-or-read" && contract.Transfer == "none" && len(contract.MutationTargets) == 0
}

// runtimeBuiltinOutputConflict checks destinations independently of producer effects.
func runtimeBuiltinOutputConflict(w RuntimeStatementPreservationWitness, fact, command, operands string) bool {
	enum := strings.HasPrefix(command, "ENUMFUNC") || strings.HasPrefix(command, "ENUMVAR") || strings.HasPrefix(command, "ENUMMACRO")
	if !runtimeHasBuiltinOutput(command) {
		return false
	}
	if (command == "DT_TOXML" || command == "XML_GET_BYNAME") && w.outputCFG != nil && AuthenticatedBuiltinOutputNode(*w.outputCFG, w.FunctionOwner, w.SourceNode, command) == BuiltinOutputNoWrite {
		return false
	}
	args, ok := runtimeMutationArguments(operands)
	if !ok {
		return true
	}
	literal := func(i int) (string, bool) {
		if i >= len(args) {
			return "", false
		}
		var value string
		ok := withSourceExpressionNamePolicy(args[i], w.NamePolicy, w.SyntaxPolicy, func(e summaryExprRef) bool {
			if e.node().kind != sourceString {
				return false
			}
			value = e.symbol()
			return true
		})
		return value, ok
	}
	target := ""
	first := false
	switch {
	case enum:
		if s, ok := literal(0); ok && s == "" {
			return false
		}
		target = "RESULTS"
		if len(args) == 2 {
			target = args[1]
		}
	case command == "DT_TOXML":
		target = "RESULTS:1"
		first = true
		if len(args) == 2 {
			target = args[1]
		}
	case command == "DT_COLUMN_NAMES":
		target = "RESULTS"
		if len(args) == 2 {
			target = args[1]
		}
	case command == "DT_SELECT":
		target = "RESULT"
		if len(args) == 4 {
			target = args[3]
		}
	case command == "ENUMFILES":
		target = "RESULTS"
		if len(args) == 4 {
			target = args[3]
		}
	case command == "REGEXPMATCH":
		if len(args) <= 2 {
			return false
		}
		if len(args) == 4 {
			t, valid := runtimeStatementTargetWithPolicy(args[2], w.NamePolicy, w.SyntaxPolicy)
			if !valid || runtimeForTargetOverlaps(fact, t, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
				return true
			}
			target = args[3]
		} else {
			var disabled bool
			withSourceExpressionNamePolicy(args[2], w.NamePolicy, w.SyntaxPolicy, func(e summaryExprRef) bool {
				v, ok := evalCompactSourceConstant(e)
				disabled = ok && v.Constant() && v.Kind == IntegerValue && v.Min == 0
				return true
			})
			if disabled {
				return false
			}
			if runtimeSystemOutputOverlaps(w, fact, "RESULT", "1", false) {
				return true
			}
			target = "RESULTS"
		}
	default:
		if len(args) < 3 {
			return false
		}
		if command == "XML_GET" {
			doc, d := literal(0)
			path, p := literal(1)
			if d && p && xmlproof.XMLXPathSelectsNoNodes(doc, path) {
				return false
			}
			first = d && p && xmlproof.XMLXPathSelectsDocumentRoot(doc, path)
		}
		var number bool
		withSourceExpressionNamePolicy(args[2], w.NamePolicy, w.SyntaxPolicy, func(e summaryExprRef) bool {
			v, ok := evalCompactSourceConstant(e)
			number = ok && v.Constant() && v.Kind == IntegerValue
			return true
		})
		if !number {
			if t, ok := runtimeStatementTargetWithPolicy(args[2], w.NamePolicy, w.SyntaxPolicy); ok {
				stringValue, known := runtimeMutationDeclarationStringWithPolicy(t.base, w.Declarations, w.NamePolicy)
				number = known && !stringValue
				if !known {
					results, _ := runtimeStatementTargetWithPolicy("RESULTS", w.NamePolicy, w.SyntaxPolicy)
					if runtimeForTargetOverlaps(fact, results, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
						return true
					}
				}
			} else {
				return true
			}
		}
		if number {
			target = "RESULTS"
		} else {
			target = args[2]
		}
	}
	t, valid := runtimeStatementTargetWithPolicy(target, w.NamePolicy, w.SyntaxPolicy)
	if !valid {
		return true
	}
	if first {
		if command == "DT_TOXML" && len(args) != 2 {
			t.array = true
			t.exact = "$ARRAY:RESULTS:1"
		} else {
			t.array = true
			t.exact = "$ARRAY:" + t.base + ":0"
		}
	} else {
		t.array = false
		t.exact = ""
	}
	return runtimeForTargetOverlaps(fact, t, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy)
}

func runtimeDirectOutputCallOperands(source, name string, names NamePolicy, tokens SyntaxPolicy) (string, bool) {
	_, right, _, assigned := summarySourceAssignmentParts(source)
	if !assigned {
		return "", false
	}
	right = strings.TrimSpace(right)
	if !withSourceExpressionNamePolicy(right, names, tokens, func(e summaryExprRef) bool {
		return e.node().kind == sourceCall && names.Equal(NameFunctions, e.symbol(), name)
	}) {
		return "", false
	}
	open := strings.IndexByte(right, '(')
	if open < 0 || !strings.HasSuffix(right, ")") {
		return "", false
	}
	return right[open+1 : len(right)-1], true
}

func runtimeHasBuiltinOutput(name string) bool {
	return strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMVAR") || strings.HasPrefix(name, "ENUMMACRO") || name == "DT_TOXML" || name == "DT_SELECT" || name == "DT_COLUMN_NAMES" || name == "XML_GET" || name == "XML_GET_BYNAME" || name == "REGEXPMATCH" || name == "ENUMFILES"
}

func runtimeImplicitOutputConflict(w RuntimeStatementPreservationWitness, fact, name string, command bool) (bool, bool) {
	var indices []string
	switch name {
	case "CHKDATA", "CHKCHARADATA":
		indices = []string{"0"}
	case "HTML_SUBSTRING":
		indices = []string{"0", "1"}
	case "FIND_CHARADATA":
		indices = []string{""}
	default:
		return false, false
	}

	for _, index := range indices {
		if runtimeSystemOutputOverlaps(w, fact, "RESULTS", index, true) {
			return true, true
		}
	}
	if command && name != "HTML_SUBSTRING" && runtimeSystemOutputOverlaps(w, fact, "RESULT", "0", false) {
		return true, true
	}
	return false, true
}

func runtimeOutputFactString(w RuntimeStatementPreservationWitness, name string) (bool, bool) {
	if builtin, ok := runtimeMutationSystemContractWithPolicy(name, w.NamePolicy); ok {
		if runtimeMutationHasDeclarationWithPolicy(name, w.Declarations, w.NamePolicy) {
			return false, false
		}
		if w.Authority != nil {
			ranks, known := referenceRanksForAuthority(w.Authority, w.FunctionOwner, w.functionIdentity, w.NamePolicy, w.SyntaxPolicy)
			catalog := w.Authority.Catalog()
			if !known || ranks[name] != 0 || catalog == nil || len(catalog.SourceDeclarations(proofsource.DeclarationArray, w.FunctionOwner, name)) != 0 || len(catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
				return false, false
			}
		}
		return builtin.stringValue, true
	}
	if w.Authority == nil {
		value, known := runtimeMutationDeclarationStringWithPolicy(name, w.Declarations, w.NamePolicy)
		if known {
			return value, true
		}
		found, stringValue := false, false
		for _, declaration := range w.Declarations {
			if !w.NamePolicy.Equal(NameVariables, declaration.Name, name) {
				continue
			}
			command, rest := sourceCommandWithPolicy(declaration.Source, w.SyntaxPolicy)
			if command != "#DIM" && command != "#DIMS" {
				return false, false
			}
			parts, valid := runtimeMutationArguments(rest)
			if !valid || len(parts) == 0 {
				return false, false
			}
			fields := sourceSyntaxFields(parts[0])
			if len(fields) < 2 || !w.NamePolicy.Equal(NameVariables, fields[len(fields)-1], name) {
				return false, false
			}
			isRef := false
			for _, field := range fields[:len(fields)-1] {
				isRef = isRef || key(field) == "REF"
			}
			if !isRef || found {
				return false, false
			}
			found, stringValue = true, command == "#DIMS"
		}
		return stringValue, found
	}
	catalog := w.Authority.Catalog()
	if catalog == nil {
		return false, false
	}
	locals := catalog.SourceDeclarations(proofsource.DeclarationArray, w.FunctionOwner, name)
	globals := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if len(locals)+len(globals) == 0 {
		return referenceStringForAuthority(w.Authority, w.FunctionOwner, w.functionIdentity, name, w.NamePolicy, w.SyntaxPolicy)
	}
	if len(locals)+len(globals) != 1 {
		return false, false
	}
	declaration := append(locals, globals...)[0]
	if declaration.Ambiguous {
		return false, false
	}
	info, declared, ok := runtimeMutationParseDeclaration(declaration.Source)
	return info.stringValue, ok && w.NamePolicy.Equal(NameVariables, declared, name)
}

func runtimeSystemOutputOverlaps(w RuntimeStatementPreservationWitness, fact, base, index string, stringOutput bool) bool {
	factBase, array := runtimeFactArrayBase(fact)
	if !array {
		factBase = fact
	}
	if isString, known := runtimeOutputFactString(w, factBase); known && isString != stringOutput {
		return false
	}
	target := runtimeStatementMutationTarget{base: base}
	if index != "" {
		target.array = true
		target.exact = runtimeFactArrayPrefix + base + ":" + index
	}
	return runtimeForTargetOverlaps(fact, target, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy)
}

func runtimeMethodCommandResultConflict(w RuntimeStatementPreservationWitness, fact, command string) bool {
	methods := LookupVerifierContracts(command, VerifierMethodKind)
	if len(methods) == 0 {
		return false
	}
	commands := LookupVerifierContracts(command, VerifierCommandKind)
	profiles := []EngineProfile{EngineEmueraEM, EngineEmuera1824}
	if w.profileBound && (w.Profile == EngineEmueraEM || w.Profile == EngineEmuera1824) {
		profiles = []EngineProfile{w.Profile}
	}
	possible := false
	for _, profile := range profiles {
		commandAvailable := false
		for _, variant := range commands {
			if profile == EngineEmueraEM && variant.Availability.KnownEmueraEM && variant.Availability.EmueraEM || profile == EngineEmuera1824 && variant.Availability.Known1824 && variant.Availability.Emuera1824 {
				commandAvailable = true
				break
			}
		}
		if commandAvailable {
			continue
		}
		for _, variant := range methods {
			if profile == EngineEmueraEM && (!variant.Availability.KnownEmueraEM || variant.Availability.EmueraEM) || profile == EngineEmuera1824 && (!variant.Availability.Known1824 || variant.Availability.Emuera1824) {
				possible = true
				break
			}
		}
	}
	if !possible {
		return false
	}
	kind := pkcontracts.MethodReturnTypes[command]
	return kind != pkcontracts.StateResultString && runtimeSystemOutputOverlaps(w, fact, "RESULT", "0", false) ||
		kind != pkcontracts.StateResultInteger && runtimeSystemOutputOverlaps(w, fact, "RESULTS", "0", true)
}
