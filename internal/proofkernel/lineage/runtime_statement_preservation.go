package lineage

import (
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"strings"
)

type RuntimeExpressionCallPreservationWitness struct {
	Target   string
	Token    SummaryPreservationToken
	Revision SummarySourceRevision
	// Ref authenticates a read-only REF call at a particular source
	// occurrence. A token with a REF footprint is never accepted by the
	// legacy name-only path.
	Ref *RuntimeRefExpressionPreservationWitness
}

// RuntimeStringFactWitness binds a string value to the exact statement that
// consumes it. The lineage is reverified by the proof kernel; callers cannot
// supply a string and mark it as authenticated.
type RuntimeStringFactWitness struct {
	Name    string
	UseNode int
	Lineage RuntimeFactLineageWitness
}

type RuntimeStatementPreservationWitness struct {
	Source                         string
	SourceNode                     int
	SourceDigest                   string
	FunctionOwner                  string
	Fact                           string
	NamePolicy                     NamePolicy
	SyntaxPolicy                   SyntaxPolicy
	Profile                        EngineProfile
	Authority                      *CFGAuthority
	profileBound                   bool
	functionIdentity               string
	outputCFG                      *CFGCertificate
	Selector                       *RuntimeSelectorBindingWitness
	Declarations                   []MutationDeclaration
	Calls                          []RuntimeExpressionCallPreservationWitness
	StringFacts                    []RuntimeStringFactWitness
	BreakSelectors                 []RuntimeFactLineageWitness
	FunctionShadowAuthority        *proofsource.FunctionShadowAuthority
	RequireFunctionShadowAuthority bool
	AbsentOptionalCall             bool
	AbsentOptionalFormTarget       string
	AbsentOptionalFormProof        *application.FormTargetProof
	AbsentOptionalSlots            map[string]pkexpr.SystemSlotProof
	TerminalOutputDivisor          *RuntimeFactLineageWitness
}

func VerifyRuntimeStatementPreservationWithCFG(w RuntimeStatementPreservationWitness, cfg CFGCertificate) RuntimeStatementPreservationResult {
	if w.SourceNode < 0 || w.SourceNode >= len(cfg.Nodes) || trimSyntaxSpace(cfg.Nodes[w.SourceNode].Source, cfg.SyntaxPolicy) != trimSyntaxSpace(w.Source, cfg.SyntaxPolicy) ||
		cfg.Authority == nil || !runtimeCFGStatementMatches(cfg, w.SourceNode) || w.NamePolicy.Revision() != cfg.NamePolicy.Revision() || w.SyntaxPolicy.Revision() != cfg.SyntaxPolicy.Revision() {
		return runtimeStatementFailure(RuntimeFactLineageSourceMismatch, "", "", "")
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok || w.FunctionOwner != "" && !cfg.NamePolicy.Equal(NameFunctions, w.FunctionOwner, owner) {
		return runtimeStatementFailure(RuntimeFactLineageSourceMismatch, "", "", "")
	}
	w.Authority, w.Profile, w.profileBound, w.functionIdentity, w.outputCFG = cfg.Authority, cfg.Profile, true, cfg.FunctionIdentity, &cfg
	return VerifyRuntimeStatementPreservation(w)
}

type RuntimeStatementPreservationResult struct {
	Certified bool
	Failure   RuntimeFactLineageFailureKind
	Command   string
	Target    string
	Effect    string
}

func VerifyRuntimeStatementPreservation(w RuntimeStatementPreservationWitness) RuntimeStatementPreservationResult {
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy)
	if fact == "" {
		return runtimeStatementFailure(RuntimeFactLineageInvalidClaim, "", "", "")
	}
	if runtimeTerminalOutputPreserves(w) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	if w.AbsentOptionalCall && w.outputCFG != nil && CertifiesAbsentOptionalCallPreserves(w.Source, w.Authority, w.NamePolicy, w.SyntaxPolicy, w.Profile) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	if w.AbsentOptionalCall && w.outputCFG != nil && CertifiesAbsentOptionalFormCallPreserves(w.Source, w.Authority, w.NamePolicy, w.SyntaxPolicy, w.Profile,
		w.AbsentOptionalFormTarget, w.AbsentOptionalFormProof, engine.FormSourceHash(*w.outputCFG), w.SourceNode, w.functionIdentity, w.AbsentOptionalSlots) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	if runtimeSkippedFormattedCallPreserves(w) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	if runtimeSkippedDirectIncrementPreserves(w) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	if runtimeSkippedCaseIncrementsPreserve(w) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	var verifiedCalls []RuntimeExpressionCallPreservationWitness
	invalidCall := false
	for _, call := range w.Calls {
		if runtimeIgnoredStatementCall(w, call.Target) {
			continue
		}
		if !runtimeExpressionCallContextMatches(call, w.Profile, w.profileBound, w.SyntaxPolicy, w.Authority) {
			invalidCall = true
			continue
		}
		verifiedCalls = append(verifiedCalls, call)
	}
	if invalidCall {
		for _, call := range w.Calls {
			if runtimeExpressionCallContextMatches(call, w.Profile, w.profileBound, w.SyntaxPolicy, w.Authority) {
				continue
			}
			for _, verified := range verifiedCalls {
				if w.NamePolicy.Equal(NameFunctions, call.Target, verified.Target) {
					return runtimeStatementFailure(RuntimeFactLineageCallUnverified, "", call.Target, "")
				}
			}
		}
		command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
		if formatted, generated := runtimePrintFormCommand(command); !formatted || generated {
			return runtimeStatementFailure(RuntimeFactLineageCallUnverified, command, "", "")
		}
		filtered := w
		filtered.Calls = verifiedCalls
		if !verifyEvaluatedSourcePreservation(filtered, operands, true) {
			return runtimeStatementFailure(RuntimeFactLineageCallUnverified, command, "", "")
		}
		w = filtered
	}
	w.Calls = verifiedCalls
	source := trimSyntaxSpace(w.Source, w.SyntaxPolicy)
	if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") || strings.HasPrefix(source, "$") {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	command, operands := sourceCommandWithPolicy(source, w.SyntaxPolicy)
	if runtimeTimedInputMayChange(command, operands, fact, w.NamePolicy, w.SyntaxPolicy) && !runtimeSkippedTimedWait(w, command) {
		return runtimeStatementFailure(RuntimeFactLineageEffectOverlap, command, fact, "")
	}
	if command == "REPEAT" || command == "REND" {
		target := runtimeStatementMutationTarget{base: "COUNT", exact: runtimeFactArrayPrefix + "COUNT:0", array: true}
		if runtimeForTargetOverlaps(fact, target, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
			return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "COUNT", "")
		}
	}
	if w.NamePolicy.Equal(NameVariables, fact, "LINECOUNT") && (strings.HasPrefix(command, "PRINT") || command == "DRAWLINE" || command == "CLEARLINE" || command == "REUSELASTLINE") {
		return runtimeStatementFailure(RuntimeFactLineageEffectOverlap, command, "LINECOUNT", "")
	}
	if left, right, operator, assignment := summarySourceAssignmentParts(source); assignment && !runtimeStatementCommand(command) {
		if operator == "=" {
			target, valid := runtimeStatementTargetWithPolicy(left, w.NamePolicy, w.SyntaxPolicy)
			if valid {
				stringTarget, known := runtimeMutationDeclarationStringWithPolicy(target.base, w.Declarations, w.NamePolicy)
				if known && stringTarget {
					return verifyRuntimeRawStringAssignmentPreservation(w, fact, left, right, target)
				}
			}
		}
		if runtimeSkippedFormattedIncrementPreserves(w, fact, left, right, operator) {
			return RuntimeStatementPreservationResult{Certified: true}
		}
		if result := verifyRuntimeExpressionMutations(w, fact, left, ""); !result.Certified {
			return result
		}
		if result := verifyRuntimeExpressionMutations(w, fact, right, ""); !result.Certified {
			return result
		}
		return verifyRuntimeAssignmentPreservation(w, fact, left, operator)
	}
	if result := verifyRuntimeExpressionMutations(w, fact, operands, command); !result.Certified {
		return result
	}
	if command == "TWAIT" && w.NamePolicy.Equal(NameVariables, fact, "ISTIMEOUT") && !runtimeTimedInputMayChange(command, operands, fact, w.NamePolicy, w.SyntaxPolicy) {
		return verifyRuntimeStatementCalls(w, fact, command, "")
	}
	if runtimeSkippedTimedWait(w, command) {
		return verifyRuntimeStatementCalls(w, fact, command, "")
	}
	if command == "FOR" {
		parts := summarySourceOperandParts(operands)
		if len(parts) < 3 {
			return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, command, "", "")
		}
		target, ok := runtimeStatementTargetWithPolicy(parts[0], w.NamePolicy, w.SyntaxPolicy)
		if ok && target.array && target.exact == "" && len(w.BreakSelectors) != 0 {
			cfg := w.BreakSelectors[0].CFG
			if w.SourceNode >= 0 && w.SourceNode < len(cfg.Nodes) && trimSyntaxSpace(cfg.Nodes[w.SourceNode].Source, cfg.SyntaxPolicy) == source && cfg.Authority == w.Authority && cfg.FunctionIdentity == w.functionIdentity {
				v := runtimeFactLineageVerifier{nodes: cfg.Nodes, functionIdentity: cfg.FunctionIdentity, policy: w.NamePolicy, syntax: w.SyntaxPolicy, profile: w.Profile, authority: w.Authority}
				target.exact = v.breakArrayTarget(w.SourceNode, parts[0], target.base, w.BreakSelectors)
			}
		}
		if !ok || runtimeForTargetOverlaps(fact, target, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
			return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, parts[0], "")
		}
	}
	if runtimeFactStructuralCommand(command) {
		return verifyRuntimeStatementCalls(w, fact, command, "")
	}
	contract, ok := verifierCommandMetadata(command)
	if !ok {
		arity := len(summarySourceOperandParts(operands))
		if w.profileBound {
			kind := VerifierCommandKind
			if len(LookupVerifierContracts(command, kind)) == 0 {
				kind = VerifierMethodKind
			}
			contract, ok = verifierContractForCall(command, kind, w.Profile, arity)
		} else {
			contract, ok = verifierCommandContractAnyRuntime(command, arity)
		}
	}
	if !ok {
		return runtimeStatementFailure(RuntimeFactLineageUnsupportedOpcode, command, "", "")
	}
	if contract.Disposition != "modeled" {
		return runtimeStatementFailure(RuntimeFactLineageContractUnverified, command, "", contract.Effect)
	}
	_, generatedForm := runtimePrintFormCommand(command)
	if runtimeEvaluatesSource(command, contract) && !generatedForm {
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "dynamic-source", contract.Effect)
	}
	if runtimeOutputPreservesFact(command, fact, contract) {
		return verifyRuntimeStatementCalls(w, fact, command, contract.Effect)
	}
	if runtimeCharacterFact(fact) && runtimeFormattedOutput(command) && runtimeOutputContractProves(command, contract) {
		if runtimeCharacterStatementPreserves(w) {
			return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: contract.Effect}
		}
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "formatted-expression", contract.Effect)
	}
	if command == "ARRAYCOPY" {
		if result := verifyRuntimeCommandMutations(w, fact, command, operands, contract); result.Failure != 0 || result.Certified {
			return result
		}
	}
	implicitConflict, implicitOutput := runtimeImplicitOutputConflict(w, fact, command, true)
	if implicitConflict || implicitOutput && (contract.Effect != "engine" || contract.Transfer != "results-write" || len(contract.MutationTargets) != 0) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "output", contract.Effect)
	}
	if !implicitOutput && runtimeStatementContractOverlaps(contract, fact, statementEffectScope(w)) {
		return runtimeStatementFailure(RuntimeFactLineageEffectOverlap, command, "", contract.Effect)
	}
	if runtimeBuiltinOutputConflict(w, fact, command, operands) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "output", contract.Effect)
	}
	if runtimeMethodCommandResultConflict(w, fact, command) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "result", contract.Effect)
	}
	if !implicitOutput && !runtimeHasBuiltinOutput(command) && contract.Result != ResultVoid && len(LookupVerifierContracts(command, VerifierMethodKind)) != 0 && summaryEffectMask(contract.Effect)&summaryEffectEngine != 0 && runtimeForTargetOverlaps(fact, runtimeStatementMutationTarget{}, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "engine", contract.Effect)
	}

	if failure := verifyRuntimeCommandMutations(w, fact, command, operands, contract); failure.Failure != 0 {
		return failure
	}
	return verifyRuntimeStatementCalls(w, fact, command, contract.Effect)
}

func runtimeIgnoredStatementCall(w RuntimeStatementPreservationWitness, target string) bool {
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	limit, ok := pkcontracts.RuntimeOperandLimit(command)
	if !ok {
		return false
	}
	parts := summarySourceOperandParts(operands)
	if len(parts) <= limit {
		return false
	}
	for _, part := range parts[:limit] {
		if sourceContainsEvaluatedFormat(part) || !withSourceExpressionNamePolicy(part, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(summaryExprRef) bool { return true }) {
			return false
		}
		for _, name := range sourceCallNamesRaw(part) {
			if w.NamePolicy.Equal(NameFunctions, name, target) {
				return false
			}
		}
	}
	return true
}

func runtimeSkippedTimedWait(w RuntimeStatementPreservationWitness, command string) bool {
	if command != "TWAIT" || w.Authority == nil || !w.Authority.Valid() || !w.profileBound || w.functionIdentity == "" ||
		w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) {
		return false
	}
	return sourceSkipStateForAuthority(w.Authority, w.FunctionOwner, w.functionIdentity, w.Source, w.NamePolicy, w.SyntaxPolicy) == runtimeSkipOn
}

func runtimeTimedInputMayChange(command, operands, fact string, names NamePolicy, tokens SyntaxPolicy) bool {
	input := pkcontracts.ExecutionFor(command).Input
	if input != pkcontracts.InputTimedNumber && input != pkcontracts.InputTimedString && command != "TWAIT" && command != "INPUTMOUSEKEY" {
		return false
	}
	if names.Equal(NameVariables, fact, "LINECOUNT") {
		return command != "INPUTMOUSEKEY"
	}
	if !names.Equal(NameVariables, fact, "ISTIMEOUT") {
		return false
	}
	parts := summarySourceOperandParts(operands)
	if len(parts) == 0 && command == "INPUTMOUSEKEY" {
		return false
	}
	if len(parts) == 0 {
		return true
	}
	duration := 0
	if input == pkcontracts.InputTimedNumber || input == pkcontracts.InputTimedString {
		indexes, count := pkcontracts.TimedInputIndexes(input, len(parts), false)
		if count == 0 {
			return true
		}
		duration = indexes[0]
	}
	value, ok := runtimeFactLiteral(parts[duration])
	if !ok || !value.Constant() {
		return true
	}
	return pkcontracts.TimerStarts(command, value.Min)
}

func runtimeForTargetOverlaps(fact string, target runtimeStatementMutationTarget, authority *CFGAuthority, owner, identity string, declarations []MutationDeclaration, names NamePolicy, tokens SyntaxPolicy) bool {
	if runtimeStatementTargetOverlaps(fact, target, names) {
		return true
	}
	factBase, _ := runtimeFactArrayBase(fact)
	if factBase == "" {
		factBase = fact
	}
	factRefRank, targetRefRank := 0, 0
	if authority != nil {
		ranks, ok := referenceRanksForAuthority(authority, owner, identity, names, tokens)
		if !ok {
			return true
		}
		for name, rank := range ranks {
			if names.Equal(NameVariables, name, factBase) {
				factRefRank = rank
			}
			if names.Equal(NameVariables, name, target.base) {
				targetRefRank = rank
			}
		}
	} else {
		for _, declaration := range declarations {
			command, rest := sourceCommandWithPolicy(declaration.Source, tokens)
			if command != "#DIM" && command != "#DIMS" {
				continue
			}
			parts := summarySourceOperandParts(rest)
			if len(parts) == 0 {
				continue
			}
			fields := strings.Fields(parts[0])
			if len(fields) < 2 {
				continue
			}
			isRef := false
			for _, field := range fields[:len(fields)-1] {
				isRef = isRef || strings.EqualFold(field, "REF")
			}
			if !isRef {
				continue
			}
			rank := max(1, len(parts)-1)
			if names.Equal(NameVariables, fields[len(fields)-1], factBase) {
				factRefRank = rank
			}
			if names.Equal(NameVariables, fields[len(fields)-1], target.base) {
				targetRefRank = rank
			}
		}
	}
	if factRefRank == 0 && targetRefRank == 0 {
		return false
	}
	if (factRefRank == 1 || targetRefRank == 1) && target.exact != "" {
		_, targetIndex, targetArray := strings.Cut(strings.TrimPrefix(target.exact, runtimeFactArrayPrefix), ":")
		if !targetArray {
			targetIndex = "0"
		}
		_, factIndex, factArray := strings.Cut(strings.TrimPrefix(fact, runtimeFactArrayPrefix), ":")
		if !factArray {
			factIndex = "0"
		}
		if !strings.Contains(factIndex, ":") && targetIndex != factIndex {
			return false
		}
	}
	return true
}

func verifyRuntimeRawStringAssignmentPreservation(w RuntimeStatementPreservationWitness, fact, left, right string, target runtimeStatementMutationTarget) RuntimeStatementPreservationResult {
	if !runtimeStatementTargetDeclared(target, w.Declarations, w.NamePolicy) || runtimeStatementTargetOverlaps(fact, target, w.NamePolicy) {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "", left, "")
	}
	base, array := runtimeFactArrayBase(fact)
	if !array {
		base = fact
	}
	if _, known := runtimeMutationDeclarationStringWithPolicy(base, w.Declarations, w.NamePolicy); !known {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "", base, "")
	}
	if !verifyEvaluatedSourcePreservation(w, left, false) || !verifyEvaluatedSourcePreservation(w, right, true) {
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, "", "formatted-expression", "")
	}
	return RuntimeStatementPreservationResult{Certified: true}
}

func runtimeStatementCommand(command string) bool {
	if runtimeFactStructuralCommand(command) {
		return true
	}
	_, ok := verifierCommandMetadata(command)
	return ok
}

func verifyRuntimeExpressionMutations(
	w RuntimeStatementPreservationWitness,
	fact, source, command string,
) RuntimeStatementPreservationResult {
	if w.outputCFG != nil {
		_, right, _, assigned := summarySourceAssignmentParts(w.Source)
		if assigned && strings.TrimSpace(source) == strings.TrimSpace(right) &&
			AuthenticatedBuiltinOutputNode(*w.outputCFG, w.FunctionOwner, w.SourceNode, "DT_SELECT") == BuiltinOutputNoWrite {
			return RuntimeStatementPreservationResult{Certified: true}
		}
	}
	if strings.TrimSpace(source) == "" || runtimePlainPrint(command) || sourceContainsEvaluatedFormat(w.Source) || formattedOutput(command) || generatedOutput(command) {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	parts := summarySourceOperandParts(source)
	if limit, ok := pkcontracts.RuntimeOperandLimit(command); ok && len(parts) > limit {
		parts = parts[:limit]
	}
	if len(parts) == 0 {
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "evaluated-expression", "")
	}
	context := runtimeSourceMutationContext{rootCall: true, rootBuiltin: true, shadow: w.FunctionShadowAuthority, requireShadow: w.RequireFunctionShadowAuthority, allowUnknown: true, pruneConstants: true, scope: statementEffectScope(w)}
	for index, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if command == "DT_COLUMN_NAMES" && index == 1 && len(parts) == 2 && w.Profile == EngineEmueraEM &&
			!runtimeStatementFunctionShadowed(w, command) && runtimeDeferredOutputSelector(part, w) {
			continue
		}
		if runtimeStaticFormattedLiteral(part) {
			continue
		}
		var scan runtimeSourceMutationScan
		if !withSourceExpressionNamePolicy(part, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression summaryExprRef) bool {
			scan = scanRuntimeSourceMutations(expression, fact, w.NamePolicy, context)
			return true
		}) {
			return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "evaluated-expression", "")
		}
		if scan.overlaps {
			return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, "", "")
		}
		if scan.unknown {
			return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "evaluated-expression", "")
		}
	}
	return RuntimeStatementPreservationResult{Certified: true}
}

func runtimeDeferredOutputSelector(source string, w RuntimeStatementPreservationWitness) bool {
	return withSourceExpressionNamePolicy(source, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceArray {
			return false
		}
		output, valid := runtimeMutationDeclarationWithPolicy(expression.symbol(), w.Declarations, w.NamePolicy)
		if !valid || output.constant || !output.stringValue || output.rank != 1 {
			return false
		}
		if expression.node().count != 1 {
			return false
		}
		selector := expression.arg(0)
		node := selector.node()
		if node.kind != sourceUnary || selector.symbol() != "++" && selector.symbol() != "--" && selector.symbol() != "++post" && selector.symbol() != "--post" {
			return false
		}
		target := selector.child(node.left)
		if target.node().kind != sourceIdentifier {
			return false
		}
		declared, ok := runtimeMutationDeclarationWithPolicy(target.symbol(), w.Declarations, w.NamePolicy)
		return ok && !declared.constant && !declared.stringValue
	})
}

func runtimeStaticFormattedLiteral(source string) bool {
	source = strings.TrimSpace(source)
	if !strings.HasPrefix(source, `@"`) {
		return false
	}
	end, ok := sourceQuotedEnd(source, 2)
	return ok && strings.TrimSpace(source[end:]) == ""
}

func verifyRuntimeAssignmentPreservation(
	w RuntimeStatementPreservationWitness,
	fact, left, operator string,
) RuntimeStatementPreservationResult {
	target, ok := runtimeStatementTargetWithPolicy(left, w.NamePolicy, w.SyntaxPolicy)
	if ok && runtimeForTargetOverlaps(fact, target, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, "", left, "")
	}
	if !ok || !runtimeStatementTargetDeclared(target, w.Declarations, w.NamePolicy) ||
		!runtimeMutationOperatorMatchesWithPolicy(operator, w.Declarations, target.base, w.NamePolicy) {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "", left, "")
	}
	return verifyRuntimeStatementCalls(w, fact, "", "")
}

func verifyRuntimeCommandMutations(
	w RuntimeStatementPreservationWitness,
	fact, command, operands string,
	contract Contract,
) RuntimeStatementPreservationResult {
	if len(contract.MutationTargets) == 0 {
		return RuntimeStatementPreservationResult{Certified: true}
	}
	arguments, ok := runtimeMutationArguments(operands)
	if !ok || !runtimeStatementArity(contract, len(arguments)) {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, command, "", contract.Effect)
	}
	if command == "ARRAYCOPY" {
		return verifyRuntimeArrayCopyDestination(w, fact, arguments, contract.Effect)
	}
	for _, index := range contract.MutationTargets {
		if index < 0 || index >= len(arguments) {
			return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, command, "", contract.Effect)
		}
		target, valid := runtimeStatementTargetWithPolicy(arguments[index], w.NamePolicy, w.SyntaxPolicy)
		if valid && runtimeStatementTargetOverlaps(fact, target, w.NamePolicy) {
			return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, arguments[index], contract.Effect)
		}
		if !valid || !runtimeStatementTargetDeclared(target, w.Declarations, w.NamePolicy) {
			return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, command, arguments[index], contract.Effect)
		}
	}
	return RuntimeStatementPreservationResult{Certified: true}
}

func verifyRuntimeArrayCopyDestination(
	w RuntimeStatementPreservationWitness,
	fact string,
	arguments []string,
	effect string,
) RuntimeStatementPreservationResult {
	if len(arguments) != 2 {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "ARRAYCOPY", "", effect)
	}
	sourceName, sourceOK := runtimeArrayCopyOperandName(w, arguments[0])
	targetName, targetOK := runtimeArrayCopyOperandName(w, arguments[1])
	if !sourceOK || !targetOK {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "ARRAYCOPY", arguments[1], effect)
	}
	_, sourceIndexes := runtimeMutationTargetShape(sourceName)
	_, targetIndexes := runtimeMutationTargetShape(targetName)
	source, sourceDeclared := runtimeArrayCopyDeclaration(sourceName, w.Declarations, w.NamePolicy)
	target, targetDeclared := runtimeArrayCopyDeclaration(targetName, w.Declarations, w.NamePolicy)
	if sourceIndexes != 0 || targetIndexes != 0 || !sourceDeclared || !targetDeclared ||
		source.rank <= 0 || target.rank <= 0 || source.rank != target.rank ||
		source.stringValue != target.stringValue || source.character || target.character || target.constant || !target.writable {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "ARRAYCOPY", targetName, effect)
	}
	targetShape, valid := runtimeStatementTargetWithPolicy(targetName, w.NamePolicy, w.SyntaxPolicy)
	if !valid || targetShape.array {
		return runtimeStatementFailure(RuntimeFactLineageMutationTargetUnknown, "ARRAYCOPY", targetName, effect)
	}
	if runtimeStatementTargetOverlaps(fact, targetShape, w.NamePolicy) {
		return runtimeStatementFailure(RuntimeFactLineageMutationConflict, "ARRAYCOPY", targetName, effect)
	}
	return verifyRuntimeStatementCalls(w, fact, "ARRAYCOPY", effect)
}

func runtimeArrayCopyOperandName(w RuntimeStatementPreservationWitness, source string) (string, bool) {
	var name string
	ok := withSourceExpressionNamePolicy(source, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		switch node.kind {
		case sourceString:
			name = expression.symbol()
			return name != ""
		case sourceIdentifier:
			verifier := evaluatedSourceVerifier{witness: w, strings: map[string]bool{}}
			name, _ = verifier.dynamicStringValue(expression.symbol())
			return name != ""
		default:
			return false
		}
	})
	if !ok {
		return "", false
	}
	target := runtimeMutationCanonicalClaimTargetWithPolicyAndSyntax(name, w.NamePolicy, w.SyntaxPolicy)
	return target, target != ""
}

type runtimeArrayCopyDeclarationInfo struct {
	constant, stringValue, writable, character bool
	rank                                       int
}

func runtimeArrayCopyDeclaration(target string, declarations []MutationDeclaration, policy NamePolicy) (runtimeArrayCopyDeclarationInfo, bool) {
	rawName, indexes := runtimeMutationTargetShape(target)
	name, ok := policy.Normalize(NameVariables, rawName)
	if !ok || name == "" {
		return runtimeArrayCopyDeclarationInfo{}, false
	}
	var result runtimeArrayCopyDeclarationInfo
	found := false
	for _, declaration := range declarations {
		declarationName, declarationOK := policy.Normalize(NameVariables, declaration.Name)
		if !declarationOK || declarationName != name {
			continue
		}
		info, parsedName, parsed := runtimeArrayCopyParseDeclaration(declaration.Source)
		parsedName, parsedNameOK := policy.Normalize(NameVariables, parsedName)
		if !parsed || !parsedNameOK || parsedName != name || indexes > 0 && indexes != info.rank || found {
			return runtimeArrayCopyDeclarationInfo{}, false
		}
		result, found = info, true
	}
	if found {
		return result, true
	}
	contract, known := runtimeMutationSystemContractWithPolicy(target, policy)
	if !known {
		return runtimeArrayCopyDeclarationInfo{}, false
	}
	return runtimeArrayCopyDeclarationInfo{
		constant: contract.constant, stringValue: contract.stringValue, writable: contract.writable,
		character: contract.storage == systemVariableCharacter, rank: int(contract.rank),
	}, indexes == 0 || runtimeSystemTargetRank(contract, indexes)
}

func runtimeArrayCopyParseDeclaration(source string) (runtimeArrayCopyDeclarationInfo, string, bool) {
	command, rest := sourceCommand(trimSyntaxSpace(source, defaultSyntaxPolicy()))
	if command != "#DIM" && command != "#DIMS" {
		return runtimeArrayCopyDeclarationInfo{}, "", false
	}
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	fields := sourceSyntaxFields(before)
	if len(fields) == 0 {
		return runtimeArrayCopyDeclarationInfo{}, "", false
	}
	parts, partsOK := runtimeMutationArguments(rest)
	if !partsOK || len(parts) == 0 {
		return runtimeArrayCopyDeclarationInfo{}, "", false
	}
	info := runtimeArrayCopyDeclarationInfo{stringValue: command == "#DIMS", rank: len(parts) - 1, writable: true}
	for _, field := range fields[:len(fields)-1] {
		switch key(field) {
		case "CONST":
			info.constant = true
		case "REF":
			// REF array tokens are valid ARRAYCOPY operands when bound.
		default:
			return runtimeArrayCopyDeclarationInfo{}, "", false
		}
	}
	name := trimSyntaxSpace(fields[len(fields)-1], defaultSyntaxPolicy())
	return info, name, name != ""
}

func verifyRuntimeStatementCalls(
	w RuntimeStatementPreservationWitness,
	fact, command, effect string,
) RuntimeStatementPreservationResult {
	source := w.Source
	opcode, operands := sourceCommandWithPolicy(source, w.SyntaxPolicy)
	if limit, ok := pkcontracts.RuntimeOperandLimit(opcode); ok {
		parts := summarySourceOperandParts(operands)
		if len(parts) > limit {
			operands = strings.Join(parts[:limit], ",")
			source = opcode + " " + operands
		}
	}
	if runtimeOutputWait(opcode) && fact != "TARGET" && !runtimeCharacterFact(fact) {
		return runtimeStatementFailure(RuntimeFactLineageEffectOverlap, command, "wait", effect)
	}
	formatted, generated := runtimePrintFormCommand(opcode)
	if contract, ok := verifierCommandMetadata(opcode); ok && formatted {
		form := !generated
		if form && verifyLiteralFormOutputCalls(w, operands, fact) {
			return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: effect}
		}
		if !form && verifyLiteralFormOutputCalls(w, operands, fact) {
			return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: effect}
		}
		source = operands
		if !form {
			source = "STRFORM(" + operands + ")"
		}
		if contract.Disposition == "modeled" && verifyEvaluatedSourcePreservation(w, source, form) {
			return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: effect}
		}
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "formatted-expression", effect)
	}
	if opcode, operands := sourceCommandWithPolicy(source, w.SyntaxPolicy); runtimeFactStructuralCommand(opcode) {
		source = operands
	} else if contract, ok := verifierCommandMetadata(opcode); ok && contract.ArgumentPolicy == "raw" && runtimePlainPrint(opcode) {
		source = ""
	}
	evaluated := sourceContainsEvaluatedFormat(source)
	for _, name := range sourceCallNamesRaw(source) {
		if contract, builtin := verifierBuiltinMetadata(name, w.NamePolicy); builtin && !runtimeStatementFunctionShadowed(w, name) && runtimeEvaluatesSource(key(name), contract) {
			evaluated = true
		}
	}
	if evaluated {
		if left, right, _, assignment := summarySourceAssignmentParts(source); assignment {
			source = left + "," + right
		} else if !runtimeFactStructuralCommand(opcode) {
			source = operands
		}
		if verifyEvaluatedSourcePreservation(w, source, false) {
			return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: effect}
		}
		return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, "evaluated-source", effect)
	}
	pending := append([]RuntimeExpressionCallPreservationWitness(nil), w.Calls...)
	occurrences, occurrenceOK := []runtimeSourceCallOccurrence(nil), true
	for _, call := range pending {
		if snapshot, ok := call.Token.Snapshot(); call.Ref != nil || ok && snapshot.RefMask != 0 {
			occurrences, occurrenceOK = runtimeSourceCallOccurrences(w.Source, w.NamePolicy, w.SyntaxPolicy, w.Profile)
			break
		}
	}
	callOrdinal := 0
	executed, executionKnown := runtimeSourceExecutedCallOrdinals(source, w)
	for _, name := range sourceCallNamesRaw(source) {
		if executionKnown && callOrdinal < len(executed) && !executed[callOrdinal] {
			callOrdinal++
			continue
		}
		normalized, nameKnown := w.NamePolicy.Normalize(NameFunctions, name)
		if nameKnown && w.outputCFG != nil && AuthenticatedBuiltinOutputNode(*w.outputCFG, w.FunctionOwner, w.SourceNode, normalized) == BuiltinOutputNoWrite {
			callOrdinal++
			continue
		}
		if contract, builtin := verifierBuiltinMetadata(name, w.NamePolicy); builtin && !runtimeStatementFunctionShadowed(w, name) {
			name = key(name)
			var em, legacy bool
			for _, variant := range LookupVerifierContracts(name, VerifierMethodKind) {
				em = em || variant.Availability.EmueraEM
				legacy = legacy || variant.Availability.Emuera1824
			}
			if w.Profile == EngineEmueraEM && !em || w.Profile == EngineEmuera1824 && !legacy || w.Profile != EngineEmueraEM && w.Profile != EngineEmuera1824 && (!em || !legacy) {
				return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, name, contract.Effect)
			}
			if conflict, handled := runtimeImplicitOutputConflict(w, fact, name, false); handled {
				if conflict || contract.Disposition != "modeled" || contract.Effect != "engine" || contract.Transfer != "results-write" || runtimeEvaluatesSource(name, contract) || len(contract.MutationTargets) != 0 {
					return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, name, contract.Effect)
				}
				callOrdinal++
				continue
			}
			if runtimeHasBuiltinOutput(name) {
				operands, ok := runtimeDirectOutputCallOperands(w.Source, name, w.NamePolicy, w.SyntaxPolicy)
				if !ok || runtimeBuiltinOutputConflict(w, fact, name, operands) {
					return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, name, contract.Effect)
				}
			}
			if name == "MAP_GETKEYS" {
				if !runtimeMapGetKeysPreservesFact(w, fact, contract) {
					return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, name, contract.Effect)
				}
				callOrdinal++
				continue
			}
			if !runtimeHasBuiltinOutput(name) && summaryEffectMask(contract.Effect)&summaryEffectEngine != 0 && runtimeForTargetOverlaps(fact, runtimeStatementMutationTarget{}, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy) {
				return runtimeStatementFailure(RuntimeFactLineageMutationConflict, command, name, contract.Effect)
			}
			if contract.Disposition != "modeled" || runtimeEvaluatesSource(name, contract) || contract.Transfer == "variable-write" ||
				len(contract.MutationTargets) != 0 || runtimeStatementContractOverlaps(contract, fact, statementEffectScope(w)) && !runtimeMethodPreservesFact(name, fact, contract, w.NamePolicy) {
				return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, name, contract.Effect)
			}
			callOrdinal++
			continue
		}
		var occurrence *runtimeSourceCallOccurrence
		if occurrenceOK && callOrdinal < len(occurrences) {
			candidate := occurrences[callOrdinal]
			if key(candidate.Target) == name {
				occurrence = &candidate
			}
		}
		index := runtimeStatementCallWitnessForOccurrence(pending, name, fact, occurrence, w.Source, statementEffectScope(w), w.NamePolicy)
		if index < 0 {
			return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, name, effect)
		}
		pending = append(pending[:index], pending[index+1:]...)
		callOrdinal++
	}
	if len(pending) != 0 {
		dead, ok := runtimeDeadCallOccurrences(source, executed, executionKnown, w.NamePolicy, w.SyntaxPolicy)
		if !ok {
			return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, pending[0].Target, effect)
		}
		for _, call := range pending {
			index := runtimeDeadCallWitnessIndex(call, dead)
			if index < 0 {
				return runtimeStatementFailure(RuntimeFactLineageEvaluatedCallUnverified, command, call.Target, effect)
			}
			dead = append(dead[:index], dead[index+1:]...)
		}
	}
	return RuntimeStatementPreservationResult{Certified: true, Command: command, Effect: effect}
}

func verifierBuiltinMetadata(name string, policy NamePolicy) (Contract, bool) {
	canonical := key(name)
	contract, ok := verifierMethodMetadata(canonical)
	if !ok || !policy.Equal(NameFunctions, name, canonical) {
		return Contract{}, false
	}
	return contract, true
}

func runtimeStatementFunctionShadowed(w RuntimeStatementPreservationWitness, name string) bool {
	if authority := w.FunctionShadowAuthority; authority != nil {
		if !authority.ValidFor(w.NamePolicy) {
			return true
		}
		return authority.Shadows(name, w.NamePolicy)
	}
	return w.RequireFunctionShadowAuthority
}

func runtimeMethodPreservesFact(name, fact string, contract Contract, policy NamePolicy) bool {
	if key(name) != "HTML_SUBSTRING" || contract.Disposition != "modeled" || contract.Effect != "engine" || contract.Transfer != "results-write" {
		return false
	}
	fact = canonicalRuntimeFactLineageWithPolicy(fact, policy)
	if fact == "RESULTS" {
		return false
	}
	if base, array := runtimeFactArrayBase(fact); array {
		return base != "RESULTS"
	}
	return !strings.HasPrefix(fact, runtimeFactArrayPrefix+"RESULTS:")
}

func runtimeMetadataReferenceCall(w RuntimeStatementPreservationWitness, expression summaryExprRef) bool {
	name := expression.symbol()
	canonical := key(name)
	if canonical != "GETNUM" && canonical != "ERDNAME" ||
		!w.NamePolicy.Equal(NameFunctions, name, canonical) || runtimeStatementFunctionShadowed(w, name) {
		return false
	}
	_, ok := verifierContractForCall(canonical, VerifierMethodKind, w.Profile, int(expression.node().count))
	return ok
}

func runtimeSourceExecutedCallOrdinals(source string, witness RuntimeStatementPreservationWitness) ([]bool, bool) {
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	parts := []string{source}
	if left, right, _, assignment := summarySourceAssignmentParts(source); assignment {
		parts = []string{left, right}
	} else if command, operands := sourceCommand(source); runtimeFactStructuralCommand(command) {
		parts = []string{operands}
	} else if command, operands := sourceCommand(source); runtimePlainPrint(command) {
		parts = []string{operands}
	}
	executed := make([]bool, 0)
	targets := make([]string, 0)
	var visit func(summaryExprRef, bool)
	visit = func(expression summaryExprRef, dead bool) {
		if !expression.valid() {
			return
		}
		node := expression.node()
		if node.kind == sourceCall {
			executed = append(executed, !dead)
			targets = append(targets, key(expression.symbol()))
			metadata := runtimeMetadataReferenceCall(witness, expression)
			for index := range int(node.count) {
				visit(expression.arg(index), dead || metadata && index == 0)
			}
			return
		}
		switch node.kind {
		case sourceUnary:
			visit(expression.child(node.left), dead)
		case sourceBinary:
			visit(expression.child(node.left), dead)
			rightDead := dead
			if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok {
				if _, skipped := pksyntax.ShortCircuit(expression.symbol(), value); skipped {
					rightDead = true
				}
			}
			visit(expression.child(node.right), rightDead)
		case sourceConditional:
			visit(expression.child(node.left), dead)
			thenDead, elseDead := dead, dead
			if value, ok := evalCompactSourceConstant(expression.child(node.left)); ok && value.Constant() {
				if value.Min == 0 {
					thenDead = true
				} else {
					elseDead = true
				}
			}
			visit(expression.child(node.right), thenDead)
			visit(expression.child(node.third), elseDead)
		case sourceArray:
			for index := range int(node.count) {
				visit(expression.arg(index), dead)
			}
		}
	}
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if !withSourceExpression(part, func(expression summaryExprRef) bool {
			visit(expression, false)
			return true
		}) {
			return nil, false
		}
	}
	sourceTargets := sourceCallNames(source)
	if len(targets) != len(sourceTargets) {
		return nil, false
	}
	for index := range targets {
		if targets[index] != key(sourceTargets[index]) {
			return nil, false
		}
	}
	return executed, true
}

func runtimeDeadCallOccurrences(source string, executed []bool, known bool, names NamePolicy, syntaxPolicy SyntaxPolicy) ([]runtimeSourceCallOccurrence, bool) {
	if !known {
		return nil, false
	}
	occurrences, ok := runtimeSourceCallOccurrencesForExpression(source, names, syntaxPolicy)
	if !ok || len(occurrences) != len(executed) {
		return nil, false
	}
	dead := make([]runtimeSourceCallOccurrence, 0)
	for index, occurrence := range occurrences {
		if !executed[index] {
			dead = append(dead, occurrence)
		}
	}
	return dead, true
}

func runtimeSourceCallOccurrencesForExpression(source string, names NamePolicy, syntaxPolicy SyntaxPolicy) ([]runtimeSourceCallOccurrence, bool) {
	parts := []string{source}
	if left, right, _, assignment := summarySourceAssignmentParts(source); assignment {
		parts = []string{left, right}
	} else if command, operands := sourceCommand(source); runtimeFactStructuralCommand(command) {
		parts = []string{operands}
	} else if command, _ := sourceCommand(source); command != "" && !strings.Contains(source, "(") {
		return nil, true
	}
	occurrences := make([]runtimeSourceCallOccurrence, 0)
	ordinal := 0
	for operand, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if !withSourceExpressionNamePolicy(part, callSiteExpressionPolicy(names), syntaxPolicy, func(root summaryExprRef) bool {
			return collectRuntimeSourceCalls(root, operand, &ordinal, &occurrences, names)
		}) {
			return nil, false
		}
	}
	return occurrences, true
}

func runtimeDeadCallWitnessIndex(call RuntimeExpressionCallPreservationWitness, dead []runtimeSourceCallOccurrence) int {
	match := -1
	for index := range dead {
		occurrence := dead[index]
		if call.Ref != nil {
			if !call.Ref.Actual.Site.NamePolicy.Equal(NameFunctions, call.Target, occurrence.Target) {
				continue
			}
		} else if key(call.Target) != key(occurrence.Target) {
			continue
		}
		if call.Ref != nil && !runtimeCallOccurrenceMatches(occurrence, call.Ref.Actual.Expression, call.Ref.Actual) {
			continue
		}
		if match >= 0 {
			return -1
		}
		match = index
	}
	return match
}

func runtimePlainPrint(command string) bool {
	return plainOutput(command)
}

func runtimeStatementCallWitnessForOccurrence(calls []RuntimeExpressionCallPreservationWitness, name, fact string, occurrence *runtimeSourceCallOccurrence, source string, scope effectScope, policies ...NamePolicy) int {
	for index, call := range calls {
		snapshot, ok := call.Token.Snapshot()
		if !ok {
			continue
		}
		if len(policies) != 0 && snapshot.Policy.Revision() != policies[0].Revision() {
			continue
		}
		nameMatches := snapshot.Policy.Equal(NameFunctions, call.Target, name)
		if call.Ref != nil {
			nameMatches = call.Ref.Actual.Site.NamePolicy.Equal(NameFunctions, call.Target, name)
		}
		if !nameMatches {
			continue
		}
		if call.Ref == nil && snapshot.RefMask != 0 {
			if occurrence != nil && snapshot.Policy.Equal(NameFunctions, occurrence.Target, name) && call.Revision.Valid() && call.Token.ValidForRevision(call.Revision) && !snapshot.ScopedUnknown && summaryPreservationActuals(snapshot.RefMask, occurrence.Actuals) {
				owner, valid := application.CallSiteFunctionOwner(scope.identity, snapshot.Policy)
				if !valid || scope.authority == nil || snapshot.Policy.Equal(NameFunctions, name, owner) {
					continue
				}
				if engine.IsScopedLocalFact(fact, snapshot.Policy) && !call.Token.PreservesScopedLocalFact(fact, call.Revision) {
					continue
				}
				actuals := append([]CallSiteActual(nil), occurrence.Actuals...)
				for i := range actuals {
					if i < 64 && snapshot.RefMask&(uint64(1)<<i) != 0 && !callPreservationActual(actuals[i]) {
						valid = false
						break
					}
					actuals[i].Name = callSiteActualNameForOwner(actuals[i].Name, owner, snapshot.Policy)
				}
				boundFact := canonicalRuntimeFactLineageWithPolicy(callSiteFactNameForOwner(fact, owner, snapshot.Policy), snapshot.Policy)
				if valid && boundFact != "" && !runtimeEffectOverlap(snapshot.Effects, boundFact, scope) && !summaryPreservationMutationOverlap(snapshot.Mutations, actuals, boundFact, snapshot.Policy) {
					return index
				}
			}
			continue
		}
		if !runtimeEmbeddedCallPreservesWitness(call, name, fact, scope) {
			continue
		}
		if call.Ref == nil {
			return index
		}
		if occurrence != nil && verifyRuntimeRefExpressionPreservation(*call.Ref, call, *occurrence, source, name, fact) {
			return index
		}
	}
	return -1
}

func runtimeEmbeddedCallPreservesWitness(call RuntimeExpressionCallPreservationWitness, name, fact string, scope effectScope) bool {
	snapshot, ok := call.Token.Snapshot()
	if !ok {
		return false
	}
	tokenName, known := snapshot.Policy.Normalize(NameFunctions, name)
	if !known {
		return false
	}
	if call.Ref != nil {
		normalized, ok := call.Ref.Actual.Site.NamePolicy.Normalize(NameFunctions, name)
		if !ok {
			return false
		}
		tokenName = normalized
	}
	if snapshot.Function != tokenName {
		return false
	}
	if !call.Revision.Valid() || !call.Token.ValidForRevision(call.Revision) {
		return false
	}
	if snapshot.Effects == 0 && len(snapshot.Mutations) == 0 && snapshot.RefMask == 0 && !snapshot.ScopedUnknown {
		return call.Ref == nil
	}
	if call.Ref == nil {
		return snapshot.RefMask == 0 && !runtimeEffectOverlap(snapshot.Effects, fact, scope) &&
			!summaryPreservationMutationOverlap(snapshot.Mutations, nil, fact, snapshot.Policy)
	}
	return !runtimeEffectOverlap(snapshot.Effects, fact, scope) &&
		!summaryPreservationMutationOverlap(snapshot.Mutations, nil, fact, snapshot.Policy)
}

type runtimeStatementMutationTarget struct {
	base  string
	exact string
	array bool
}

func runtimeStatementTargetWithPolicy(source string, policy NamePolicy, syntax SyntaxPolicy) (runtimeStatementMutationTarget, bool) {
	var target runtimeStatementMutationTarget
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		switch node.kind {
		case sourceIdentifier:
			target.base, _ = policy.Normalize(NameVariables, expression.symbol())
			target.exact = canonicalRuntimeFactLineageWithPolicy(target.base, policy)
		case sourceArray:
			target.base, _ = policy.Normalize(NameVariables, expression.symbol())
			target.array = true
			canonical, valid := runtimeMutationCanonicalTargetWithPolicyAndSyntax(source, policy, syntax)
			if valid {
				target.exact = runtimeFactArrayPrefix + canonical
			}
		default:
			return false
		}
		return target.base != ""
	})
	return target, ok && target.base != ""
}

func runtimeStatementTargetDeclared(target runtimeStatementMutationTarget, declarations []MutationDeclaration, policy NamePolicy) bool {
	if runtimeMutationHasDeclarationWithPolicy(target.base, declarations, policy) {
		info, found := runtimeMutationDeclarationWithPolicy(target.base, declarations, policy)
		return found && !info.constant
	}
	if contract, ok := runtimeMutationSystemContractWithPolicy(target.base, policy); ok {
		return contract.writable && (!target.array || contract.rank > 0)
	}
	return false
}

func runtimeStatementTargetOverlaps(fact string, target runtimeStatementMutationTarget, policy NamePolicy) bool {
	factBase, factArray := runtimeFactArrayBase(fact)
	if !factArray {
		factBase = canonicalRuntimeFactLineageWithPolicy(fact, policy)
	}
	if factBase != target.base {
		return false
	}
	return !factArray || !target.array || target.exact == "" || runtimeFactTargetsOverlap(fact, target.exact)
}

func runtimeStatementArity(contract Contract, actual int) bool {
	return actual >= contract.MinArity && (contract.MaxArity < 0 || actual <= contract.MaxArity)
}

func runtimeStatementContractOverlaps(contract Contract, fact string, scope effectScope) bool {
	if contract.Transfer == "variable-write" && len(contract.MutationTargets) == 0 {
		return true
	}
	if runtimeEffectOverlap(summaryEffectMask(contract.Effect), fact, scope) {
		return true
	}
	if contract.Result == ResultVoid {
		return false
	}
	base, array := runtimeFactArrayBase(fact)
	return array && summaryEngineVariable(base) || summaryEngineVariable(fact)
}

func runtimeEvaluatesSource(name string, contract Contract) bool {
	if policy, known := LookupVerifierSummaryPolicy(name); known && policy.Known && policy.EvaluatesSource {
		return true
	}
	_, generatedForm := runtimePrintFormCommand(name)
	return name == "STRFORM" || generatedForm ||
		contract.NamedVariable == "read-int" || contract.NamedVariable == "read-string"
}

func runtimeFactStructuralCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "CATCH", "ENDCATCH", "BREAK", "CONTINUE":
		return true
	default:
		return false
	}
}

func runtimeStatementFailure(
	kind RuntimeFactLineageFailureKind,
	command, target, effect string,
) RuntimeStatementPreservationResult {
	return RuntimeStatementPreservationResult{Failure: kind, Command: command, Target: target, Effect: effect}
}
