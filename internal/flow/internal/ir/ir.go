package ir

import (
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (o OperandIR) ArenaPolicy() pkpolicy.NamePolicy {
	if o.Arena == nil {
		return pkpolicy.NamePolicy{}
	}
	return o.Arena.ArenaPolicy()
}

func (ir Statement) Index() uint32 { return ir.ID &^ (EmptyStatementMask | cfgCommandMask) }

func (ir Statement) CfgCommand() model.CFGCommand {
	return model.CFGCommand((ir.ID & cfgCommandMask) >> cfgCommandShift)
}

func (ir Statement) GuardGroup() uint32 {
	if ir.Model == nil {
		return 0
	}
	return ir.Model.GuardGroups[model.StatementID(ir.Index())]
}

func (ir Statement) NamePolicy() pkpolicy.NamePolicy {
	if ir.Model != nil {
		return ir.Model.NamePolicy
	}
	return pkpolicy.NamePolicy{}
}

func (ir Statement) UncertainOperands() bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return false
	}
	mode, _ := ir.Model.Reader.AssignmentMode(record.Detail)
	return mode == model.AssignmentUncertain || record.Flags&(model.StatementUncertainOperands|model.StatementSyntaxInvalid|model.StatementFlowInvalid) != 0
}

func (ir Statement) ConditionalPresence() bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	return record != nil && record.Flags&model.StatementConditionalPresence != 0 && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) == 0
}

func NewStatementStore(arena *Arena) *StatementStore {
	return &StatementStore{
		arena: arena, Cores: make([]model.CompactStatement, 1), Locations: make([]model.SourceLocation, 1),
		DetailIDs: make([]uint32, 1), Details: make([]StatementDetail, 1), Extras: make([]statementExtra, 1),
	}
}

func NewModelStatementView(reader model.IRReader, sources []model.SourceFile, policies ...pkpolicy.NamePolicy) *ModelStatementView {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return newModelStatementView(reader, sources, policy, nil)
}

// NewFrozenModelStatementView indexes definitions for a fixed source set and name policy.
func NewFrozenModelStatementView(reader model.IRReader, sources []model.SourceFile, policy pkpolicy.NamePolicy) *ModelStatementView {
	return newModelStatementView(reader, sources, policy, &staticFunctionIndex{policy, make(map[string]staticCandidate)})
}

func newModelStatementView(reader model.IRReader, sources []model.SourceFile, policy pkpolicy.NamePolicy, candidates *staticFunctionIndex) *ModelStatementView {
	paths := make([]string, len(sources)+1)
	sourceByPath := make(map[string]int, len(sources))
	functionRanges := map[modelFunctionSourceKey]modelFunctionSourceRange{}
	stringArrayRangesValid := make([]bool, len(sources))
	metadataShadowed := map[string]bool{}
	var guardGroups map[model.StatementID]uint32
	for index, source := range sources {
		if int(source.ID) < len(paths) {
			paths[source.ID] = source.Path
		}
		sourceByPath[source.Path] = index
		indexModelFunctionSourceRanges(source, index, functionRanges)
		stringArrayRangesValid[index] = indexModelStringArrayDeclarations(source, index, functionRanges, policy)
		if len(source.GuardRegions) != 0 {
			if guardGroups == nil {
				guardGroups = make(map[model.StatementID]uint32)
			}
			for _, line := range source.Lines {
				if line.GuardGroup != 0 {
					guardGroups[line.Statement] = line.GuardGroup
				}
			}
		}
		if candidates != nil && uncertainStaticSource(source) {
			candidates.byName = nil
		}
		for position, function := range source.Functions {
			symbol := source.IR.Symbol(function.Name)
			if candidates != nil && candidates.byName != nil {
				candidates.add(symbol, index, position)
			}
			name := FunctionReferenceName(policy, symbol)
			if name == "GETNUM" || name == "ERDNAME" {
				metadataShadowed[name] = true
			}
		}
	}
	return &ModelStatementView{
		Arena: NewModelExprArena(reader, policy), Reader: reader, metadataShadowed: metadataShadowed, Paths: paths,
		Sources: sources, SourceByPath: sourceByPath, FunctionRanges: functionRanges, NamePolicy: policy, stringArrayRangesValid: stringArrayRangesValid, GuardGroups: guardGroups,
		staticCharacterCalls: &sync.Map{}, staticPrivateNames: &sync.Map{},
		staticCandidates: candidates,
	}
}

func (v *ModelStatementView) BindMetadataFunctions(functions map[string]Function, custom map[string]bool, complete bool) {
	if v == nil {
		return
	}
	if !complete {
		v.definiteExpressionMethods = nil
		return
	}
	customNames := make(map[string]bool, len(custom))
	for name, enabled := range custom {
		if !enabled {
			continue
		}
		normalized, ok := v.NamePolicy.Normalize(pkpolicy.NameFunctions, name)
		if !ok {
			normalized = Key(name)
		}
		customNames[normalized] = true
	}
	v.definiteExpressionMethods = make(map[string]bool)
	for name, function := range functions {
		if !customNames[name] && function.Definite && function.Expression && !function.Ambiguous && !function.Duplicate {
			v.definiteExpressionMethods[name] = true
		}
	}
	for name := range v.metadataShadowed {
		function, ok := functions[name]
		if ok && !customNames[name] && function.Definite && !function.Expression && !function.Ambiguous && !function.Duplicate {
			delete(v.metadataShadowed, name)
		}
	}
}

func (ir Statement) DefiniteExpressionMethod(name string) bool {
	if ir.Model == nil {
		return false
	}
	name = FunctionReferenceName(ir.Model.NamePolicy, name)
	return name != "" && ir.Model.definiteExpressionMethods[name]
}

func (v *ModelStatementView) SourceFile(path string) (model.SourceFile, bool) {
	if v == nil {
		return model.SourceFile{}, false
	}
	index, ok := v.SourceByPath[path]
	if !ok || index < 0 || index >= len(v.Sources) {
		return model.SourceFile{}, false
	}
	return v.Sources[index], true
}

func (v *ModelStatementView) FunctionSourceRange(path string, header model.StatementID) (model.SourceFile, modelFunctionSourceRange, bool) {
	source, ok := v.SourceFile(path)
	if !ok {
		return model.SourceFile{}, modelFunctionSourceRange{}, false
	}
	sourceIndex := v.SourceByPath[path]
	rangeInfo, ok := v.FunctionRanges[modelFunctionSourceKey{file: sourceIndex, header: header}]
	return source, rangeInfo, ok && rangeInfo.valid
}

func (ir Statement) RuntimeEffect(site uint32, family model.RuntimeEffectFamily) (model.RuntimeEffect, bool) {
	if ir.Model == nil || ir.Model.RuntimeEffects == nil {
		return model.RuntimeEffect{}, false
	}
	effect, ok := ir.Model.RuntimeEffects[RuntimeEffectKey{model.StatementID(ir.Index()), site, family}]
	return effect, ok
}

func (s *StatementStore) AddStatement(at model.SourceLocation, core model.CompactStatement) uint32 {
	s.Cores = append(s.Cores, core)
	s.Locations = append(s.Locations, at)
	s.DetailIDs = append(s.DetailIDs, 0)
	return uint32(len(s.Cores) - 1)
}

func (s *StatementStore) AddDetail(detail StatementDetail) uint32 {
	if s == nil {
		return 0
	}
	s.Details = append(s.Details, detail)
	return uint32(len(s.Details) - 1)
}

func (s *StatementStore) AddExtra(extra statementExtra) uint32 {
	if s == nil {
		return 0
	}
	s.Extras = append(s.Extras, extra)
	return uint32(len(s.Extras) - 1)
}

func (ir Statement) Arena() *Arena {
	if ir.Model != nil {
		return ir.Model.Arena
	}
	if ir.Store == nil {
		return nil
	}
	return ir.Store.arena
}

func (ir Statement) CachedDetail() *StatementDetail {
	index := ir.Index()
	if ir.Store == nil || int(index) >= len(ir.Store.DetailIDs) {
		return nil
	}
	detailID := ir.Store.DetailIDs[index]
	if detailID == 0 || int(detailID) >= len(ir.Store.Details) {
		return nil
	}
	return &ir.Store.Details[detailID]
}

func (ir Statement) CachedExtra() *statementExtra {
	detail := ir.CachedDetail()
	if detail == nil || detail.ExtraID == 0 || int(detail.ExtraID) >= len(ir.Store.Extras) {
		return nil
	}
	return &ir.Store.Extras[detail.ExtraID]
}

func compactLocationIn(arena *Arena, at Location) model.SourceLocation {
	return model.SourceLocation{
		File: model.FileID(arena.InternSymbol(at.File)), Line: uint32(at.Line), Column: uint32(at.Column),
	}
}

func compactStatementIn(arena *Arena, st SyntaxStatement) model.CompactStatement {
	core := model.CompactStatement{
		Text: st.Text, Kind: st.Kind, TokenCount: st.TokenCount,
		Command: arena.InternSymbol(st.Command),
		Name:    arena.InternSymbol(st.Name),
		Target:  arena.InternSymbol(st.Target),
	}
	if st.Operands != "" {
		if start := strings.Index(st.Text, st.Operands); start >= 0 {
			core.OperandStart, core.OperandLen = uint32(start), uint32(len(st.Operands))
		}
	}
	if st.first != "" {
		core.First = arena.InternSymbol(st.first)
		core.FirstKind = st.firstKind
	}
	return core
}

func (ir Statement) Location() Location {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return Location{}
		}
		path := ""
		if int(record.Location.File) < len(ir.Model.Paths) {
			path = ir.Model.Paths[record.Location.File]
		}
		return Location{File: path, Line: int(record.Location.Line), Column: int(record.Location.Column)}
	}
	if ir.Store == nil {
		return Location{}
	}
	at := ir.Store.Locations[ir.Index()]
	arena := ir.Arena()
	return Location{
		File: arena.SymbolValue(model.SymbolID(at.File)),
		Line: int(at.Line), Column: int(at.Column),
	}
}

func (ir Statement) Statement() SyntaxStatement {
	if ir.ID&EmptyStatementMask != 0 {
		return SyntaxStatement{}
	}
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return SyntaxStatement{}
		}
		reader := ir.Model.Reader
		target, tokenCount := modelStatementTarget(reader.Symbol(record.Target), record.TokenCount, record.Flags)
		text := reader.Text(record.Text)
		st := SyntaxStatement{
			Kind: record.Kind, Text: text, Command: reader.Symbol(record.Command),
			Operands: statementOperands(text, record.OperandStart, record.OperandLen),
			Name:     reader.Symbol(record.Name), Target: target, first: reader.Symbol(record.First),
			firstKind: record.FirstKind, TokenCount: tokenCount,
		}
		if command := ir.CfgCommand(); command != model.CFGNone && command != model.CFGGuardOptional {
			st.Kind, st.Command = model.StatementCommand, command.String()
		}
		return st
	}
	if ir.Store == nil {
		return SyntaxStatement{}
	}
	return ir.StoredStatement()
}

func modelStatementTarget(target string, tokenCount uint16, flags model.StatementFlags) (string, uint16) {
	if flags&model.StatementMutationTargetFlag != 0 {
		target = ""
	}
	return target, tokenCount
}

func statementOperands(text string, start, length uint32) string {
	end := uint64(start) + uint64(length)
	if length == 0 || end > uint64(len(text)) {
		return ""
	}
	return text[start:uint32(end)]
}

func (ir Statement) StoredStatement() SyntaxStatement {
	stCore := ir.Store.Cores[ir.Index()]
	operands := statementOperands(stCore.Text, stCore.OperandStart, stCore.OperandLen)
	arena := ir.Arena()
	if arena == nil {
		return SyntaxStatement{Kind: stCore.Kind, Text: stCore.Text, Operands: operands}
	}
	st := SyntaxStatement{
		Kind: stCore.Kind, Text: stCore.Text, Operands: operands,
		Command:    arena.SymbolValue(stCore.Command),
		Name:       arena.SymbolValue(stCore.Name),
		Target:     arena.SymbolValue(stCore.Target),
		TokenCount: stCore.TokenCount,
	}
	if stCore.First != 0 {
		st.first = arena.SymbolValue(stCore.First)
		st.firstKind = stCore.FirstKind
	}
	return st
}

func (ir Statement) CachedDeclaration() model.DeclarationSyntax {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return model.DeclarationSyntax{}
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok || detail.Declaration == 0 {
			return model.DeclarationSyntax{}
		}
		declaration, _ := ir.Model.Reader.Declaration(detail.Declaration)
		return declaration
	}
	detail := ir.CachedDetail()
	if detail == nil || detail.declaration == 0 {
		return model.DeclarationSyntax{}
	}
	declaration, _ := ir.Store.reader.Declaration(detail.declaration)
	return declaration
}

func (ir Statement) FunctionHeader() model.FunctionHeader {
	if ir.Model == nil {
		return model.FunctionHeader{}
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return model.FunctionHeader{}
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return model.FunctionHeader{}
	}
	header, _ := ir.Model.Reader.FunctionHeader(detail.Function)
	return header
}

func (ir Statement) CachedFormTarget() (model.FormTargetRecord, []model.FormPartRecord, OperandView, bool) {
	_, target, parts, arguments, ok := ir.CachedFormTargetIdentity()
	return target, parts, arguments, ok
}

func (ir Statement) CachedFormTargetIdentity() (model.FormTargetID, model.FormTargetRecord, []model.FormPartRecord, OperandView, bool) {
	if ir.Model == nil {
		return 0, model.FormTargetRecord{}, nil, OperandView{}, false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return 0, model.FormTargetRecord{}, nil, OperandView{}, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || detail.FormTarget == 0 {
		return 0, model.FormTargetRecord{}, nil, OperandView{}, false
	}
	target, ok := ir.Model.Reader.FormTarget(detail.FormTarget)
	if !ok {
		return 0, model.FormTargetRecord{}, nil, OperandView{}, false
	}
	return detail.FormTarget, target, ir.Model.Reader.FormParts(target.Parts), OperandView{
		Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: target.Arguments,
	}, true
}

func (ir Statement) EachCachedIndexUse(visit func(string, *Arena, []model.ExprID, bool) bool) bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil || record.Flags&model.StatementIndexesParsed == 0 {
		return false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return true
	}
	for _, use := range ir.Model.Reader.IndexUses(detail.Indexes) {
		if !use.Complete() || ir.MetadataSelectorIndexUse(record, use) {
			continue
		}
		node := ir.Model.Arena.NodeAt(use.Expression)
		if node.Kind != model.ExprArray {
			continue
		}
		if !visit(ir.Model.Reader.Symbol(node.Symbol()), ir.Model.Arena,
			ir.Model.Arena.ArgSpan(node.Left, node.Count), use.Character()) {
			break
		}
	}
	return true
}

// EachConstructedIndexUse reports array selectors that the native argument
// builder restructures before execution. Unique metadata methods keep only
// reference arguments and constant short-circuited branches opaque.
func (ir Statement) EachConstructedIndexUse(visit func(string, *Arena, []model.ExprID, bool) bool) bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil || record.Flags&model.StatementIndexesParsed == 0 {
		return false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return true
	}
	for _, use := range ir.Model.Reader.IndexUses(detail.Indexes) {
		if !use.Complete() || ir.MetadataSelectorIndexUse(record, use) || ir.MetadataConstructionIndexUse(record, detail, use) {
			continue
		}
		node := ir.Model.Arena.NodeAt(use.Expression)
		if node.Kind != model.ExprArray {
			continue
		}
		if !visit(ir.Model.Reader.Symbol(node.Symbol()), ir.Model.Arena,
			ir.Model.Arena.ArgSpan(node.Left, node.Count), use.Character()) {
			break
		}
	}
	return true
}

func (ir Statement) MetadataConstructionIndexUse(record *model.StatementRecord, detail model.StatementDetail, use model.IndexUseRecord) bool {
	if ir.Model == nil || record == nil || !ir.Model.NamePolicy.ForSourceNamesKnown() {
		return false
	}
	statementStart := record.Text.Offset
	for _, call := range ir.Model.Reader.ExpressionCalls(statementDetailCalls(ir.Model.Reader, record.Detail)) {
		name := FunctionReferenceName(ir.NamePolicy(), ir.Model.Reader.Symbol(call.Target))
		if !constructionOpaqueCall(name) || ir.MetadataBuiltinShadowed(name) {
			continue
		}
		if call.Text.Store != record.Text.Store || call.Text.Offset < statementStart {
			continue
		}
		callStart := call.Text.Offset - statementStart
		callText := ir.Model.Reader.Text(call.Text)
		if uint64(use.Offset) < uint64(callStart) || uint64(use.Offset)+uint64(use.Length) > uint64(callStart)+uint64(len(callText)) {
			continue
		}
		local := int(use.Offset)
		if name != "GETNUM" && name != "ERDNAME" {
			return methodConstructionIndexIgnored(name, use, record.Text.Offset, ir.Model.Reader.Operands(call.Arguments))
		}
		arguments := ir.Model.Reader.Operands(call.Arguments)
		for index, argument := range arguments {
			if argument.Text.Store != record.Text.Store || argument.Text.Offset < record.Text.Offset {
				continue
			}
			start := int(argument.Text.Offset - record.Text.Offset)
			end := start + int(argument.Text.Length)
			if local < start || local+int(use.Length) > end {
				continue
			}
			if index == 0 {
				return true
			}
			if index == 1 {
				return false
			}
			if index != 2 || len(arguments) < 2 || !isConstantMetadataKey(ir.Model.Reader.Text(arguments[1].Text)) {
				return true
			}
			argumentSource := ir.Model.Reader.Text(argument.Text)
			if metadataExpressionContainsCall(argumentSource) {
				return true
			}
			return metadataIndexSkippedByConstantBranch(argumentSource, local-start)
		}
	}
	return false
}

func constructionOpaqueCall(name string) bool {
	switch name {
	case "GETNUM", "ERDNAME", "REPLACE", "STRJOIN", "FINDELEMENT", "FINDLASTELEMENT",
		"XML_GET", "XML_GET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME":
		return true
	default:
		return false
	}
}

func methodConstructionIndexIgnored(name string, use model.IndexUseRecord, recordStart uint32, arguments []model.OperandRecord) bool {
	if name == "FINDELEMENT" || name == "FINDLASTELEMENT" ||
		name == "XML_GET" || name == "XML_GET_BYNAME" ||
		name == "XML_REPLACE" || name == "XML_REPLACE_BYNAME" {
		return false
	}
	if name != "STRJOIN" {
		return true
	}
	local := int(use.Offset)
	for index, argument := range arguments {
		start := int(argument.Text.Offset - recordStart)
		end := start + int(argument.Text.Length)
		if local >= start && local+int(use.Length) <= end {
			return index == 0
		}
		if index == 0 && local < end {
			return true
		}
	}
	return true
}

func metadataExpressionContainsCall(source string) bool {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
	if !ok {
		return true
	}
	var visit func(model.ExprID) bool
	visit = func(current model.ExprID) bool {
		node, ok := store.Node(current)
		if !ok {
			return true
		}
		if node.Kind == model.ExprCall {
			return true
		}
		var children []model.ExprID
		switch node.Kind {
		case model.ExprUnary:
			children = []model.ExprID{node.Left}
		case model.ExprBinary:
			children = []model.ExprID{node.Left, node.Right}
		case model.ExprConditional:
			children = []model.ExprID{node.Left, node.Right, node.Third}
		case model.ExprArray:
			children = store.Args(node)
		}
		for _, child := range children {
			if visit(child) {
				return true
			}
		}
		return false
	}
	return visit(id)
}

func isConstantMetadataKey(source string) bool {
	source = strings.TrimSpace(source)
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return false
	}
	node, ok := store.Node(id)
	return ok && node.Kind == model.ExprString && !node.FormattedDynamic()
}

func metadataIndexSkippedByConstantBranch(source string, useOffset int) bool {
	return metadataBranchSkippedInRegion(source, 0, len(source), useOffset)
}

func metadataBranchSkippedInRegion(source string, start, end, useOffset int) bool {
	for start < end && (source[start] == ' ' || source[start] == '\t' || source[start] == '(') {
		if source[start] == '(' && matchingOuterParen(source, start, end) {
			start++
			end--
			continue
		}
		start++
	}
	for start < end && (source[end-1] == ' ' || source[end-1] == '\t' || source[end-1] == ')') {
		if source[end-1] == ')' && matchingOuterParen(source, start, end) {
			end--
			continue
		}
		end--
	}
	question := topLevelOperator(source, start, end, '?')
	if question < 0 {
		if strings.Contains(source[start:end], "?") {
			return true
		}
		return strings.Contains(source[start:end], "&&") || strings.Contains(source[start:end], "||") || strings.Contains(source[start:end], "!&") || strings.Contains(source[start:end], "!|")
	}
	hash := topLevelOperator(source, question+1, end, '#')
	if hash < 0 {
		return true
	}
	if useOffset < question {
		return metadataBranchSkippedInRegion(source, start, question, useOffset)
	}
	condition, known := EvalConstExpr(strings.TrimSpace(source[start:question]), nil)
	if !known {
		return true
	}
	selectedStart, selectedEnd := question+1, hash
	if condition == 0 {
		selectedStart, selectedEnd = hash+1, end
	}
	if useOffset < selectedStart || useOffset >= selectedEnd {
		return true
	}
	return metadataBranchSkippedInRegion(source, selectedStart, selectedEnd, useOffset)
}

func topLevelOperator(source string, start, end int, target byte) int {
	depth := 0
	quoted, escaped := false, false
	for index := start; index < end; index++ {
		char := source[index]
		if quoted {
			if escaped {
				escaped = false
			} else if char == '\\' {
				escaped = true
			} else if char == '"' {
				quoted = false
			}
			continue
		}
		switch char {
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && char == target {
				return index
			}
		}
	}
	return -1
}

func matchingOuterParen(source string, start, end int) bool {
	if start >= end || source[start] != '(' || source[end-1] != ')' {
		return false
	}
	depth := 0
	quoted, escaped := false, false
	for index := start; index < end; index++ {
		char := source[index]
		if quoted {
			if escaped {
				escaped = false
			} else if char == '\\' {
				escaped = true
			} else if char == '"' {
				quoted = false
			}
			continue
		}
		if char == '"' {
			quoted = true
		} else if char == '(' {
			depth++
		} else if char == ')' {
			depth--
			if depth == 0 && index != end-1 {
				return false
			}
		}
	}
	return depth == 0
}

func (ir Statement) MetadataSelectorIndexUse(record *model.StatementRecord, use model.IndexUseRecord) bool {
	if ir.Model == nil || record == nil || !ir.Model.NamePolicy.ForSourceNamesKnown() {
		return false
	}
	statementStart := record.Text.Offset
	for _, call := range ir.Model.Reader.ExpressionCalls(statementDetailCalls(ir.Model.Reader, record.Detail)) {
		name := FunctionReferenceName(ir.NamePolicy(), ir.Model.Reader.Symbol(call.Target))
		if name != "GETNUM" && name != "ERDNAME" || name == "ERDNAME" && !strings.EqualFold(strings.TrimSpace(ir.Model.Engine), "emuera-em") || ir.MetadataBuiltinShadowed(name) {
			continue
		}
		text := ir.Model.Reader.Text(call.Text)
		start, end, ok := metadataFirstArgumentSpan(text)
		if !ok || call.Text.Store != record.Text.Store || call.Text.Offset < statementStart {
			continue
		}
		callStart := call.Text.Offset - statementStart
		if uint64(callStart)+uint64(start) <= uint64(use.Offset) && uint64(use.Offset)+uint64(use.Length) <= uint64(callStart)+uint64(end) {
			return true
		}
	}
	return false
}

func (ir Statement) MetadataEvaluatedCallNames() []string {
	names := ir.RawCachedCallNames()
	if ir.Model == nil {
		return names
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return names
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || detail.Calls.Count == 0 {
		return names
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	if len(names) != len(calls) {
		return names
	}
	ignored := make(map[int]bool)
	statementStart := record.Text.Offset
	for index, call := range calls {
		name := FunctionReferenceName(ir.NamePolicy(), ir.Model.Reader.Symbol(call.Target))
		if name != "GETNUM" && name != "ERDNAME" || name == "ERDNAME" && !strings.EqualFold(strings.TrimSpace(ir.Model.Engine), "emuera-em") || ir.MetadataBuiltinShadowed(name) {
			continue
		}
		text := ir.Model.Reader.Text(call.Text)
		start, end, valid := metadataFirstArgumentSpan(text)
		if !valid || call.Text.Store != record.Text.Store || call.Text.Offset < statementStart {
			continue
		}
		firstStart := uint64(call.Text.Offset-statementStart) + uint64(start)
		firstEnd := uint64(call.Text.Offset-statementStart) + uint64(end)
		for nestedIndex, nested := range calls {
			if nested.Text.Store != record.Text.Store || nested.Text.Offset < statementStart {
				continue
			}
			nestedStart := uint64(nested.Text.Offset - statementStart)
			nestedEnd := nestedStart + uint64(nested.Text.Length)
			if nestedIndex != index && nestedStart >= firstStart && nestedEnd <= firstEnd {
				ignored[nestedIndex] = true
			}
		}
	}
	if len(ignored) == 0 {
		return names
	}
	filtered := make([]string, 0, len(names)-len(ignored))
	for index, name := range names {
		if !ignored[index] {
			filtered = append(filtered, name)
		}
	}
	return filtered
}

func statementDetailCalls(reader model.IRReader, id model.StatementDetailID) model.ExpressionCallRange {
	detail, ok := reader.StatementDetail(id)
	if !ok {
		return model.ExpressionCallRange{}
	}
	return detail.Calls
}

func (ir Statement) MetadataBuiltinShadowed(name string) bool {
	return ir.Model.metadataShadowed[name]
}

func metadataFirstArgumentSpan(source string) (int, int, bool) {
	open := strings.IndexByte(source, '(')
	if open < 0 {
		return 0, 0, false
	}
	depth := 0
	quoted, escaped := false, false
	for index := open + 1; index < len(source); index++ {
		char := source[index]
		if quoted {
			if escaped {
				escaped = false
			} else if char == '\\' {
				escaped = true
			} else if char == '"' {
				quoted = false
			}
			continue
		}
		switch char {
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return open + 1, index, true
			}
			depth--
		case ',':
			if depth == 0 {
				return open + 1, index, true
			}
		}
	}
	return 0, 0, false
}

func CommandOperandsCached(ir Statement, operands string) bool {
	return ir.OperandsCached() || strings.TrimSpace(operands) == ""
}

func (s Source) LineCount() int {
	if s.store != nil {
		return len(s.testLines)
	}
	return s.Flow.LineCount()
}

func (s Source) Line(index int) Statement {
	if index < 0 || index >= s.LineCount() {
		return Statement{}
	}
	if s.store != nil {
		return Statement{Store: s.store, ID: s.testLines[index]}
	}
	line, _ := s.Flow.Line(index)
	id := uint32(line.Statement())
	if line.Empty() {
		id |= EmptyStatementMask
	}
	id |= uint32(line.CFGCommand()) << cfgCommandShift
	return Statement{Store: s.store, Model: s.Model, ID: id}
}

func (s Source) MaterializeLines() []Statement {
	lines := make([]Statement, s.LineCount())
	for i := range lines {
		lines[i] = s.Line(i)
	}
	return lines
}

func (s Source) FunctionCount() int {
	if s.store != nil {
		return len(s.testFunctions)
	}
	return s.Flow.FunctionCount()
}

func (s Source) Function(index int) (FunctionIR, bool) {
	if index < 0 || index >= s.FunctionCount() {
		return FunctionIR{}, false
	}
	if s.store != nil {
		return s.testFunctions[index], true
	}
	flowFunction, _ := s.Flow.Function(index)
	header := Statement{Model: s.Model, ID: uint32(flowFunction.Header)}
	name, _ := s.NamePolicy.NormalizeDefinition(pkpolicy.NameFunctions, s.Model.Arena.SymbolValue(flowFunction.Name))
	return FunctionIR{
		Name: name, At: header.Location(),
		Declaration: int(flowFunction.Declaration), End: int(flowFunction.End),
	}, true
}

func NewStatementIR(at Location, st SyntaxStatement) Statement {
	return newStatementIRIn(NewExprArena(), at, st)
}

func newStatementIRIn(arena *Arena, at Location, st SyntaxStatement) Statement {
	if arena == nil {
		arena = NewExprArena()
	}
	return NewStatementIRInStore(NewStatementStore(arena), at, st)
}

func NewStatementIRInStore(store *StatementStore, at Location, st SyntaxStatement) Statement {
	return NewStatementIRInStoreWithPolicy(store, at, st, StatementCachePolicy{
		assignment: true, increment: true, expression: true, caseClause: true,
	})
}

func NewStatementIRInStoreWithPolicy(store *StatementStore, at Location, st SyntaxStatement, policy StatementCachePolicy) Statement {
	if store == nil {
		store = NewStatementStore(NewExprArena())
	}
	arena := store.arena
	ir := Statement{
		Store: store,
	}
	ir.ID = store.AddStatement(compactLocationIn(arena, at), compactStatementIn(arena, st))
	cacheStatementDetail(&ir, st, policy)
	return ir
}

func cacheStatementDetail(ir *Statement, st SyntaxStatement, policy StatementCachePolicy) {
	if ir == nil || ir.Store == nil {
		return
	}
	store, arena := ir.Store, ir.Store.arena
	detail := StatementDetail{}
	var extra statementExtra
	hasExtra := cacheStatementCallNames(ir, st, &extra)
	if policy.expression && cacheStatementExpression(st) {
		detail.expression = NewOperandIRIn(arena, st.Operands)
	}
	structuredOperands := cacheStatementOperands(st.Command)
	cacheOperands := structuredOperands && !ir.OperandsCached()
	cacheStatementOperandValues(store, arena, st.Operands, cacheOperands, &detail)
	detail.HasOperands = cacheOperands
	if policy.caseClause && st.Command == "CASE" && !ir.CasesCached() {
		extra.caseClauses = parseCaseClausesIn(arena, st.Operands)
		hasExtra = true
	}
	if assignment, ok := cachedAssignmentIn(arena, st.Text, policy.assignment); ok {
		extra.assignment, extra.hasAssignment, hasExtra = assignment, true, true
	}
	if increment, by, ok := cachedIncrementIn(arena, st.Text, policy.increment); ok {
		extra.increment, extra.incrementBy, hasExtra = increment, by, true
	}
	if hasExtra {
		detail.ExtraID = store.AddExtra(extra)
	}
	if hasExtra || detail.expression.raw != 0 || detail.HasOperands {
		store.DetailIDs[ir.Index()] = store.AddDetail(detail)
	}
}

func cacheStatementCallNames(ir *Statement, st SyntaxStatement, extra *statementExtra) bool {
	if ir.CallsCached() {
		return false
	}
	for _, call := range StatementExprCalls(st) {
		extra.callNames = append(extra.callNames, Key(call.Target))
	}
	return len(extra.callNames) != 0
}

func cacheStatementOperandValues(store *StatementStore, arena *Arena, operands string, enabled bool, detail *StatementDetail) {
	if !enabled || strings.TrimSpace(operands) == "" {
		return
	}
	detail.OperandAt = uint32(len(store.Operands))
	cursor := NewTopLevelCursor(operands)
	for {
		raw, ok := cursor.Next()
		if !ok {
			break
		}
		store.Operands = append(store.Operands, NewOperandIRIn(arena, raw))
	}
	detail.OperandN = uint32(len(store.Operands) - int(detail.OperandAt))
}

func cachedAssignmentIn(arena *Arena, text string, enabled bool) (AssignmentIR, bool) {
	if !enabled {
		return AssignmentIR{}, false
	}
	parts, ok := model.ParseAssignmentParts(text, model.DefaultSyntaxPolicy())
	if !ok {
		return AssignmentIR{}, false
	}
	return AssignmentIR{
		Target:   NewOperandIRIn(arena, strings.TrimSpace(text[:parts.Start])),
		Operator: parts.Operator,
		Value:    NewOperandIRIn(arena, text[parts.Equal+1:]),
	}, true
}

func cachedIncrementIn(arena *Arena, source string, enabled bool) (OperandIR, int8, bool) {
	if !enabled {
		return OperandIR{}, 0, false
	}
	parts, ok := model.ParseIncrement(source, model.DefaultSyntaxPolicy())
	if !ok {
		return OperandIR{}, 0, false
	}
	target, delta := strings.TrimSpace(source[parts.Start:parts.End]), parts.Delta
	operand := NewOperandIRIn(arena, target)
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return OperandIR{}, 0, false
	}
	return operand, delta, true
}

func (v OperandView) Len() int {
	if v.Span.Count != 0 {
		return int(v.Span.Count)
	}
	return len(v.values)
}

func (v OperandView) At(index int) (OperandIR, bool) {
	if index < 0 || index >= v.Len() {
		return OperandIR{}, false
	}
	if v.Span.Count == 0 {
		return v.values[index], true
	}
	record, ok := v.Reader.Operand(v.Span.Start + model.OperandID(index))
	if !ok {
		return OperandIR{}, false
	}
	return ModelOperandIR(v.Arena, record), true
}

func (v OperandView) Slice() []OperandIR {
	if v.Span.Count == 0 {
		return v.values
	}
	values := make([]OperandIR, 0, v.Span.Count)
	for i := 0; i < int(v.Span.Count); i++ {
		if value, ok := v.At(i); ok {
			values = append(values, value)
		}
	}
	return values
}

func (v OperandView) Each(visit func(OperandIR) bool) {
	for i := 0; i < v.Len(); i++ {
		value, ok := v.At(i)
		if !ok || !visit(value) {
			return
		}
	}
}

func AppendUniqueExpressionOperand(values []OperandIR, operand OperandIR) []OperandIR {
	if !operand.Parsed {
		return append(values, operand)
	}
	for _, existing := range values {
		if existing.Parsed && existing.Arena == operand.Arena && existing.Expression == operand.Expression {
			return values
		}
	}
	return append(values, operand)
}

func SameAssignmentOperand(left, right OperandIR) bool {
	if left.text != (model.TextRef{}) && right.text != (model.TextRef{}) {
		return left.text == right.text
	}
	return SameAssignmentSource(left.Source(), right)
}

func SameAssignmentSource(source string, operand OperandIR) bool {
	return strings.TrimSpace(source) != "" && strings.TrimSpace(source) == strings.TrimSpace(operand.Source())
}

func CachedOperandIn(arena *Arena, detail *StatementDetail, operands []OperandIR, extra *statementExtra, raw string) OperandIR {
	trimmed := strings.TrimSpace(raw)
	if detail == nil {
		return NewOperandIRIn(arena, raw)
	}
	if strings.TrimSpace(detail.expression.Source()) == trimmed {
		return detail.expression
	}
	for _, operand := range operands {
		if strings.TrimSpace(operand.Source()) == trimmed {
			return operand
		}
	}
	if extra != nil && extra.hasAssignment {
		if strings.TrimSpace(extra.assignment.Target.Source()) == trimmed {
			return extra.assignment.Target
		}
		if strings.TrimSpace(extra.assignment.Value.Source()) == trimmed {
			return extra.assignment.Value
		}
	}
	if extra != nil && extra.incrementBy != 0 && strings.TrimSpace(extra.increment.Source()) == trimmed {
		return extra.increment
	}
	return NewOperandIRIn(arena, raw)
}

func parseCaseClausesIn(arena *Arena, source string) []CaseClauseIR {
	if arena == nil {
		arena = NewExprArena()
	}
	var clauses []CaseClauseIR
	cursor := NewTopLevelCursor(source)
	for {
		raw, ok := cursor.Next()
		if !ok {
			break
		}
		clauses = append(clauses, parseCaseClauseIn(arena, raw))
	}
	return clauses
}

func parseCaseClauseIn(arena *Arena, raw string) CaseClauseIR {
	clause := CaseClauseIR{Raw: strings.TrimSpace(raw)}
	if tail, ok := cutUppercasePrefix(clause.Raw, "IS"); ok && tail != "" {
		first, _ := utf8.DecodeRuneInString(tail)
		if unicode.IsSpace(first) || strings.ContainsRune("+-*/%&|^<>=!", first) {
			return parseCaseComparisonIn(arena, clause, tail)
		}
	}
	clause.Values = parseCaseValuesIn(arena, clause.Raw)
	return clause
}

func cutUppercasePrefix(source, prefix string) (string, bool) {
	for _, expected := range prefix {
		actual, size := utf8.DecodeRuneInString(source)
		if size == 0 || unicode.ToUpper(actual) != expected {
			return "", false
		}
		source = source[size:]
	}
	return source, true
}

func parseCaseComparisonIn(arena *Arena, clause CaseClauseIR, tail string) CaseClauseIR {
	value := strings.TrimSpace(tail)
	clause.Comparison = true
	clause.Operator = runtimelex.CaseOperator(value)
	value = strings.TrimSpace(value[len(clause.Operator):])
	clause.Values = []OperandIR{NewOperandIRIn(arena, value)}
	return clause
}

func parseCaseValuesIn(arena *Arena, value string) []OperandIR {
	left, right := caseRangeValues(value)
	if left == "" || right == "" {
		return []OperandIR{NewOperandIRIn(arena, value)}
	}
	return []OperandIR{NewOperandIRIn(arena, left), NewOperandIRIn(arena, right)}
}

func caseRangeValues(value string) (string, string) {
	left, right, ok := model.SplitCaseRange(value)
	if !ok {
		return "", ""
	}
	return left, right
}

func (ir Statement) ArgumentSources() []string {
	operands := ir.CachedOperands()
	out := make([]string, operands.Len())
	for i := range out {
		operand, _ := operands.At(i)
		out[i] = operand.Source()
	}
	return out
}

func cacheStatementExpression(st SyntaxStatement) bool {
	if strings.TrimSpace(st.Operands) == "" {
		return false
	}
	switch st.Command {
	case "IF", "ELSEIF", "WHILE", "REPEAT", "LOOP", "SIF",
		"SELECTCASE", "RETURNF", "SKIPDISP":
		return true
	}
	return false
}

func (ir Statement) CachedCallNames() []string {
	return ir.MetadataEvaluatedCallNames()
}

func (ir Statement) RawCachedCallNames() []string {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil || record.Flags&model.StatementCallsParsed == 0 {
			return nil
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok {
			return nil
		}
		calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
		out := make([]string, len(calls))
		for i, call := range calls {
			out[i] = FunctionReferenceName(ir.NamePolicy(), ir.Model.Reader.Symbol(call.Target))
		}
		return out
	}
	extra := ir.CachedExtra()
	if extra == nil {
		return nil
	}
	return extra.callNames
}

func (ir Statement) CallsCached() bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	return record != nil && record.Flags&model.StatementCallsParsed != 0
}

func (ir Statement) CachedExpression() OperandIR {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return OperandIR{}
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok || detail.Expression == 0 {
			return OperandIR{}
		}
		operand, ok := ir.Model.Reader.Operand(detail.Expression)
		if !ok {
			return OperandIR{}
		}
		return ModelOperandIR(ir.Model.Arena, operand)
	}
	detail := ir.CachedDetail()
	if detail == nil {
		return OperandIR{}
	}
	return detail.expression
}

func (ir Statement) CachedOperands() OperandView {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return OperandView{}
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if ok {
			span := detail.Operands
			if span.Count != 0 {
				return OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: span}
			}
		}
	}
	detail := ir.CachedDetail()
	if detail == nil || ir.Store == nil {
		return OperandView{}
	}
	start, end := int(detail.OperandAt), int(detail.OperandAt)+int(detail.OperandN)
	if start < 0 || end < start || end > len(ir.Store.Operands) {
		return OperandView{}
	}
	return OperandView{values: ir.Store.Operands[start:end]}
}

func (ir Statement) CachedCallArguments() OperandView {
	if ir.Model == nil {
		return OperandView{}
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return OperandView{}
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || detail.CallArguments.Count == 0 {
		return OperandView{}
	}
	return OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: detail.CallArguments}
}

func (ir Statement) CachedEvaluatedOperands() (OperandView, bool) {
	view, ok := ir.CachedEvaluatedOperandView()
	if !ok {
		return OperandView{}, false
	}
	parsed := true
	view.Each(func(operand OperandIR) bool {
		parsed = operand.Parsed
		return parsed
	})
	return view, parsed
}

func (ir Statement) CachedEvaluatedOperandView() (OperandView, bool) {
	if ir.Model == nil {
		return OperandView{}, false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil || record.Flags&model.StatementEvaluatedParsed == 0 {
		return OperandView{}, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || detail.Evaluated.Count == 0 {
		return OperandView{}, ok
	}
	return OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: detail.Evaluated}, true
}

func (ir Statement) OperandsCached() bool {
	if ir.Model != nil {
		if record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index())); record != nil {
			if detail, ok := ir.Model.Reader.StatementDetail(record.Detail); ok && detail.Operands.Count != 0 {
				return true
			}
		}
	}
	detail := ir.CachedDetail()
	return detail != nil && detail.HasOperands
}

func (ir Statement) CachedAssignment() (AssignmentIR, bool) {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return AssignmentIR{}, false
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok || detail.Assignment == 0 {
			return AssignmentIR{}, false
		}
		assignment, ok := ir.Model.Reader.Assignment(detail.Assignment)
		if !ok {
			return AssignmentIR{}, false
		}
		target, targetOK := ir.Model.Reader.Operand(assignment.Target)
		value, valueOK := ir.Model.Reader.Operand(assignment.Value)
		if !targetOK || !valueOK {
			return AssignmentIR{}, false
		}
		return AssignmentIR{
			Target:   ModelOperandIR(ir.Model.Arena, target),
			Operator: ir.Model.Reader.Symbol(assignment.Operator),
			Value:    ModelOperandIR(ir.Model.Arena, value),
		}, true
	}
	extra := ir.CachedExtra()
	if extra == nil || !extra.hasAssignment {
		return AssignmentIR{}, false
	}
	return extra.assignment, true
}

func (ir Statement) CachedIncrement() (OperandIR, int) {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return OperandIR{}, 0
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok || detail.Increment == 0 {
			return OperandIR{}, 0
		}
		operand, ok := ir.Model.Reader.Operand(detail.Increment)
		if !ok {
			return OperandIR{}, 0
		}
		return ModelOperandIR(ir.Model.Arena, operand), int(detail.IncrementBy)
	}
	extra := ir.CachedExtra()
	if extra == nil {
		return OperandIR{}, 0
	}
	return extra.increment, int(extra.incrementBy)
}

func (ir Statement) CachedCaseClauses() []CaseClauseIR {
	if ir.Model != nil {
		record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
		if record == nil {
			return nil
		}
		detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
		if !ok {
			return nil
		}
		clauses := ir.Model.Reader.CaseClauses(detail.Cases)
		out := make([]CaseClauseIR, len(clauses))
		for i, clause := range clauses {
			values := ir.Model.Reader.Operands(clause.Values)
			out[i] = CaseClauseIR{
				Raw: ir.Model.Reader.Text(clause.Text), Operator: ir.Model.Reader.Symbol(clause.Operator),
				Comparison: clause.Comparison, Values: make([]OperandIR, len(values)),
			}
			for j, value := range values {
				out[i].Values[j] = ModelOperandIR(ir.Model.Arena, value)
			}
		}
		return out
	}
	extra := ir.CachedExtra()
	if extra == nil {
		return nil
	}
	return extra.caseClauses
}

func (ir Statement) CasesCached() bool {
	if ir.Model == nil {
		return false
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	return ok && detail.Cases.Count != 0
}

func cacheStatementOperands(command string) bool {
	return contracts.NeedsTypedOperands(command)
}

func TypedOperandsIn(arena *Arena, raw []string) []OperandIR {
	if len(raw) == 0 {
		return nil
	}
	if arena == nil {
		arena = NewExprArena()
	}
	operands := make([]OperandIR, len(raw))
	for i, value := range raw {
		operands[i] = NewOperandIRIn(arena, value)
	}
	return operands
}

func NewOperandIRIn(arena *Arena, raw string) OperandIR {
	if arena == nil {
		arena = NewExprArena()
	}
	id, ok := ParseExprInto(arena, raw)
	operand := OperandIR{raw: arena.AddSource(raw), Arena: arena, Parsed: ok}
	if !ok {
		return operand
	}
	operand.Expression = id
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		operand.symbol = arena.InternSymbol(Key(arena.SymbolValue(node.Symbol())))
	case model.ExprArray:
		operand.symbol, operand.Array = arena.InternSymbol(Key(arena.SymbolValue(node.Symbol()))), true
	}
	return operand
}

func (o OperandIR) Source() string {
	if o.subexpression {
		return ExpressionSourceID(o.Arena, o.Expression)
	}
	if o.text != (model.TextRef{}) && o.Arena != nil && o.Arena.modelBacked {
		return o.Arena.reader.Text(o.text)
	}
	if o.raw == 0 || o.Arena == nil {
		return ""
	}
	return o.Arena.Source(o.raw)
}

func (o OperandIR) TextRef() model.TextRef { return o.text }

func ModelOperandIR(arena *Arena, record model.OperandRecord) OperandIR {
	operand := OperandIR{text: record.Text, Arena: arena, Expression: record.Expr,
		Array: record.Array(), Parsed: record.Parsed()}
	if operand.Parsed {
		node := arena.NodeAt(record.Expr)
		if node.Kind == model.ExprName || node.Kind == model.ExprArray {
			operand.symbol = node.Symbol()
		}
	}
	return operand
}
