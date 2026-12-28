package model

import (
	"maps"
	"slices"
	"strings"
)

type OwnedTextID uint32

type IRStore struct {
	parent       *IRStore
	expressions  ExprStore
	statements   [][]StatementRecord
	statementN   uint32
	details      []StatementDetail
	operands     []OperandRecord
	assignments  []AssignmentRecord
	cases        []CaseClauseRecord
	calls        []ExpressionCallRecord
	indexes      []IndexUseRecord
	formTargets  []FormTargetRecord
	formParts    []FormPartRecord
	declarations []DeclarationSyntax
	functions    []FunctionHeader
	ownedText    []string
	sources      []string
}

const statementPageSize = 4096

type IRBuilder struct {
	store       *IRStore
	baseStmts   uint32
	baseTargets int
}

type IRReader struct {
	assignments *AssignmentBindings
	store       *IRStore
}

func NewIRBuilder(sources []string) *IRBuilder {
	retainedSources := make([]string, len(sources)+1)
	copy(retainedSources[1:], sources)
	sourceBytes := 0
	for _, source := range sources {
		sourceBytes += len(source)
	}
	store := &IRStore{
		expressions:  NewExprStoreCapacity(sourceBytes/20 + 1),
		details:      make([]StatementDetail, 1, sourceBytes/60+1),
		operands:     make([]OperandRecord, 1, sourceBytes/29+1),
		assignments:  []AssignmentRecord{{}},
		cases:        []CaseClauseRecord{{}},
		calls:        []ExpressionCallRecord{{}},
		indexes:      []IndexUseRecord{{}},
		formTargets:  []FormTargetRecord{{}},
		formParts:    []FormPartRecord{{}},
		declarations: []DeclarationSyntax{{}},
		functions:    []FunctionHeader{{}},
		ownedText:    []string{""},
		sources:      retainedSources,
	}
	return &IRBuilder{store: store}
}

// Retains reports whether the reader shares all existing IDs with base.
func (r IRReader) Retains(base IRReader) bool {
	return r.store != nil && base.store != nil && (r.store == base.store || r.store.parent == base.store)
}

// ForkIRBuilder retains existing IDs while appending independent records.
// Existing statements and form targets cannot be edited through the fork.
func ForkIRBuilder(reader IRReader) *IRBuilder {
	if reader.store == nil {
		return nil
	}
	base := reader.store
	store := *base
	store.parent = base
	store.statements = slices.Clone(base.statements)
	if len(store.statements) != 0 && len(store.statements[len(store.statements)-1]) < statementPageSize {
		last := store.statements[len(store.statements)-1]
		copyPage := make([]StatementRecord, len(last), statementPageSize)
		copy(copyPage, last)
		store.statements[len(store.statements)-1] = copyPage
	}
	store.expressions.nodes = slices.Clip(base.expressions.nodes)
	store.expressions.args = slices.Clip(base.expressions.args)
	store.expressions.symbols.values = slices.Clip(base.expressions.symbols.values)
	store.expressions.symbols.ids = maps.Clone(base.expressions.symbols.ids)
	store.expressions.baseNodes = len(base.expressions.nodes)
	store.expressions.baseArgs = len(base.expressions.args)
	store.expressions.baseSymbols = base.expressions.symbols.Len()
	store.details = slices.Clip(base.details)
	store.operands = slices.Clip(base.operands)
	store.assignments = slices.Clip(base.assignments)
	store.cases = slices.Clip(base.cases)
	store.calls = slices.Clip(base.calls)
	store.indexes = slices.Clip(base.indexes)
	store.formTargets = slices.Clip(base.formTargets)
	store.formParts = slices.Clip(base.formParts)
	store.declarations = slices.Clip(base.declarations)
	store.functions = slices.Clip(base.functions)
	store.ownedText = slices.Clip(base.ownedText)
	return &IRBuilder{store: &store, baseStmts: base.statementN, baseTargets: len(base.formTargets)}
}

func (b *IRBuilder) AddDeclaration(declaration DeclarationSyntax) DeclarationID {
	b.store.declarations = append(b.store.declarations, declaration)
	return DeclarationID(len(b.store.declarations) - 1)
}

func (b *IRBuilder) AddFunctionHeader(header FunctionHeader) FunctionHeaderID {
	b.store.functions = append(b.store.functions, header)
	return FunctionHeaderID(len(b.store.functions) - 1)
}

func (b *IRBuilder) Expressions() *ExprStore      { return &b.store.expressions }
func (b *IRBuilder) Intern(value string) SymbolID { return b.store.expressions.Intern(value) }

func (b *IRBuilder) SourceText(file FileID, offset, length uint32) TextRef {
	if int(file) >= len(b.store.sources) || uint64(offset)+uint64(length) > uint64(len(b.store.sources[file])) {
		return TextRef{}
	}
	return SourceTextRef(file, offset, length)
}

func (b *IRBuilder) OwnedText(text string) TextRef {
	if text == "" {
		return TextRef{}
	}
	b.store.ownedText = append(b.store.ownedText, text)
	return OwnedTextRef(OwnedTextID(len(b.store.ownedText)-1), uint32(len(text)))
}

func (b *IRBuilder) SliceText(ref TextRef, offset, length uint32) TextRef {
	return ref.Slice(offset, length)
}

func (b *IRBuilder) AddStatementDetail(detail StatementDetail) StatementDetailID {
	b.store.details = append(b.store.details, detail)
	return StatementDetailID(len(b.store.details) - 1)
}

func (b *IRBuilder) AddOperand(ref TextRef) OperandID {
	return b.AddOperandWithPolicy(ref, DefaultSyntaxPolicy())
}

func (b *IRBuilder) AddOperandWithPolicy(ref TextRef, policy SyntaxPolicy) OperandID {
	return b.addOperand(ref, true, policy)
}

func (b *IRBuilder) AddPrintValueOperandWithPolicy(ref TextRef, policy SyntaxPolicy) OperandID {
	id := b.addOperand(ref, false, policy)
	record := &b.store.operands[id]
	if expr, ok := ParsePrintValueExpressionWithPolicy(&b.store.expressions, b.text(record.Text), policy); ok {
		record.Expr, record.Flags = expr, OperandParsed
		if node, _ := b.store.expressions.Node(expr); node.Kind == ExprArray {
			record.Flags |= OperandArray
		}
	}
	return id
}

func (b *IRBuilder) AddFormField(ref TextRef, policy SyntaxPolicy, stringField bool) OperandID {
	id := b.AddOperandWithPolicy(ref, policy)
	if stringField {
		b.store.operands[id].Flags |= OperandStringField
	}
	return id
}

func (b *IRBuilder) AddUnparsedOperand(ref TextRef) OperandID {
	return b.addOperand(ref, false, DefaultSyntaxPolicy())
}

func (b *IRBuilder) addOperand(ref TextRef, parse bool, policy SyntaxPolicy) OperandID {
	text := b.text(ref)
	left := len(text) - len(strings.TrimLeft(text, " \t\r\n"))
	right := len(strings.TrimRight(text, " \t\r\n"))
	if right < left {
		right = left
	}
	ref = ref.Slice(uint32(left), uint32(right-left))
	text = text[left:right]
	record := OperandRecord{Text: ref}
	if parse {
		b.parseOperand(&record, text, policy)
	}
	b.store.operands = append(b.store.operands, record)
	return OperandID(len(b.store.operands) - 1)
}

func (b *IRBuilder) parseOperand(record *OperandRecord, text string, policy SyntaxPolicy) {
	if id, ok := ParseExpressionWithPolicy(&b.store.expressions, text, policy); ok {
		record.Expr, record.Flags = id, OperandParsed
		node, _ := b.store.expressions.Node(id)
		if node.Kind == ExprArray {
			record.Flags |= OperandArray
		}
	}
}

func (b *IRBuilder) AddOperandRange(values []OperandID) OperandRange {
	if len(values) == 0 {
		return OperandRange{}
	}
	contiguous := values[0] != 0
	for i, id := range values {
		if id != values[0]+OperandID(i) || int(id) >= len(b.store.operands) {
			contiguous = false
			break
		}
	}
	if contiguous {
		return OperandRange{Start: values[0], Count: uint32(len(values))}
	}
	start := len(b.store.operands)
	for _, id := range values {
		if id == 0 || int(id) >= len(b.store.operands) {
			continue
		}
		b.store.operands = append(b.store.operands, b.store.operands[id])
	}
	return OperandRange{Start: OperandID(start), Count: uint32(len(b.store.operands) - start)}
}

func (b *IRBuilder) AddAssignment(value AssignmentRecord) AssignmentID {
	b.store.assignments = append(b.store.assignments, value)
	return AssignmentID(len(b.store.assignments) - 1)
}

func (b *IRBuilder) AddCaseClause(value CaseClauseRecord) CaseClauseID {
	b.store.cases = append(b.store.cases, value)
	return CaseClauseID(len(b.store.cases) - 1)
}

func (b *IRBuilder) AddCaseClauseRange(values []CaseClauseRecord) CaseClauseRange {
	if len(values) == 0 {
		return CaseClauseRange{}
	}
	start := len(b.store.cases)
	b.store.cases = append(b.store.cases, values...)
	return CaseClauseRange{Start: CaseClauseID(start), Count: uint32(len(values))}
}

func (b *IRBuilder) AddExpressionCalls(values []ExpressionCallRecord) ExpressionCallRange {
	if len(values) == 0 {
		return ExpressionCallRange{}
	}
	start := len(b.store.calls)
	b.store.calls = append(b.store.calls, values...)
	return ExpressionCallRange{Start: ExpressionCallID(start), Count: uint32(len(values))}
}

func (b *IRBuilder) AddIndexUses(values []IndexUseRecord) IndexUseRange {
	if len(values) == 0 {
		return IndexUseRange{}
	}
	start := len(b.store.indexes)
	b.store.indexes = append(b.store.indexes, values...)
	return IndexUseRange{Start: IndexUseID(start), Count: uint32(len(values))}
}

func (b *IRBuilder) AddFormParts(values []FormPartRecord) FormPartRange {
	if len(values) == 0 {
		return FormPartRange{}
	}
	start := len(b.store.formParts)
	b.store.formParts = append(b.store.formParts, values...)
	return FormPartRange{Start: FormPartID(start), Count: uint32(len(values))}
}

func (b *IRBuilder) AddFormTarget(value FormTargetRecord) FormTargetID {
	b.store.formTargets = append(b.store.formTargets, value)
	return FormTargetID(len(b.store.formTargets) - 1)
}

func (b *IRBuilder) UpdateFormTarget(id FormTargetID, update func(*FormTargetRecord)) bool {
	if update == nil || id == 0 || int(id) < b.baseTargets || int(id) >= len(b.store.formTargets) {
		return false
	}
	update(&b.store.formTargets[id])
	return true
}

func (b *IRBuilder) text(ref TextRef) string { return IRReader{store: b.store}.Text(ref) }

func (b *IRBuilder) AddStatement(statement StatementRecord) StatementID {
	page := int(b.store.statementN) / statementPageSize
	if page == len(b.store.statements) {
		b.store.statements = append(b.store.statements, make([]StatementRecord, 0, statementPageSize))
	}
	b.store.statements[page] = append(b.store.statements[page], statement)
	b.store.statementN++
	return StatementID(b.store.statementN)
}

func (b *IRBuilder) UpdateStatement(id StatementID, update func(*StatementRecord)) bool {
	if update == nil || id == 0 || uint32(id) <= b.baseStmts || uint32(id) > b.store.statementN {
		return false
	}
	index := uint32(id) - 1
	update(&b.store.statements[index/statementPageSize][index%statementPageSize])
	return true
}

// Reader returns a live view of the builder's current IR.
func (b *IRBuilder) Reader() IRReader { return IRReader{store: b.store} }

func (r IRReader) Text(ref TextRef) string {
	if r.store == nil {
		return ""
	}
	if ref.Owned() {
		id := ref.Store &^ ownedTextMask
		if int(id) < len(r.store.ownedText) {
			text := r.store.ownedText[id]
			end := uint64(ref.Offset) + uint64(ref.Length)
			if end <= uint64(len(text)) {
				return text[ref.Offset:end]
			}
		}
		return ""
	}
	if int(ref.Store) >= len(r.store.sources) {
		return ""
	}
	source := r.store.sources[ref.Store]
	end := uint64(ref.Offset) + uint64(ref.Length)
	if end > uint64(len(source)) {
		return ""
	}
	return source[ref.Offset:end]
}

func (r IRReader) Statement(id StatementID) (StatementRecord, bool) {
	record := r.StatementRef(id)
	if record == nil {
		return StatementRecord{}, false
	}
	return *record, true
}

func (r IRReader) StatementRef(id StatementID) *StatementRecord {
	if r.store == nil || id == 0 || uint32(id) > r.store.statementN {
		return nil
	}
	index := uint32(id) - 1
	return &r.store.statements[index/statementPageSize][index%statementPageSize]
}

func (r IRReader) StatementDetail(id StatementDetailID) (StatementDetail, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.details) {
		return StatementDetail{}, false
	}
	detail := r.store.details[id]
	if detail.Assignment == 0 || r.assignments == nil {
		return detail, true
	}
	detail.AssignmentMode = r.assignments.ByDetail[id].Mode
	switch detail.AssignmentMode {
	case AssignmentText:
		rawID := r.store.assignments[detail.Assignment].RawDetail
		raw := r.store.details[rawID]
		if rawID != 0 {
			detail.Calls, detail.Indexes = raw.Calls, raw.Indexes
		}
		detail.Evaluated, detail.Construction = raw.Evaluated, raw.Construction
	case AssignmentUncertain:
		assignment := r.store.assignments[detail.Assignment]
		target := r.store.operands[assignment.Target]
		end := uint64(target.Text.Offset) + uint64(target.Text.Length)
		detail.Evaluated, detail.Construction = OperandRange{}, OperandRange{}
		calls := r.ExpressionCalls(detail.Calls)
		for i, call := range calls {
			if call.Text.Store != target.Text.Store || uint64(call.Text.Offset) >= end {
				detail.Calls.Count = uint32(i)
				break
			}
		}
		// Index use offsets are relative to the start of the statement and target starts there.
		indexes := r.IndexUses(detail.Indexes)
		for i, use := range indexes {
			if uint32(use.Offset) >= target.Text.Length {
				detail.Indexes.Count = uint32(i)
				break
			}
		}
	}
	return detail, true
}

func (r IRReader) Operand(id OperandID) (OperandRecord, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.operands) {
		return OperandRecord{}, false
	}
	return r.store.operands[id], true
}

func (r IRReader) Operands(span OperandRange) []OperandRecord {
	end := uint64(span.Start) + uint64(span.Count)
	if r.store == nil || span.Start == 0 || end > uint64(len(r.store.operands)) {
		return nil
	}
	return r.store.operands[span.Start:OperandID(end)]
}

func (r IRReader) FirstOperandSpan(text TextRef, span OperandRange) (int, int, bool) {
	operands := r.Operands(span)
	if len(operands) == 0 || text.Store != operands[0].Text.Store || operands[0].Text.Offset < text.Offset {
		return 0, 0, false
	}
	start := uint64(operands[0].Text.Offset) - uint64(text.Offset)
	end := start + uint64(operands[0].Text.Length)
	if end > uint64(text.Length) {
		return 0, 0, false
	}
	return int(start), int(end), true
}

func (r IRReader) OperandSources(record StatementRecord, fallback string) []string {
	if detail, ok := r.StatementDetail(record.Detail); ok {
		operands := r.Operands(detail.Operands)
		if len(operands) != 0 {
			out := make([]string, len(operands))
			for i, operand := range operands {
				out[i] = r.Text(operand.Text)
			}
			return out
		}
	}
	var out []string
	cursor := NewTopLevelCursor(fallback)
	for {
		value, _, _, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, TrimSyntaxSpace(value, DefaultSyntaxPolicy()))
	}
}

func (r IRReader) Assignment(id AssignmentID) (AssignmentRecord, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.assignments) {
		return AssignmentRecord{}, false
	}
	return r.store.assignments[id], true
}

func (r IRReader) CaseClause(id CaseClauseID) (CaseClauseRecord, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.cases) {
		return CaseClauseRecord{}, false
	}
	return r.store.cases[id], true
}

func (r IRReader) CaseClauses(span CaseClauseRange) []CaseClauseRecord {
	end := uint64(span.Start) + uint64(span.Count)
	if r.store == nil || span.Start == 0 || end > uint64(len(r.store.cases)) {
		return nil
	}
	return r.store.cases[span.Start:CaseClauseID(end)]
}

func (r IRReader) ExpressionCalls(span ExpressionCallRange) []ExpressionCallRecord {
	end := uint64(span.Start) + uint64(span.Count)
	if r.store == nil || span.Start == 0 || end > uint64(len(r.store.calls)) {
		return nil
	}
	return r.store.calls[span.Start:ExpressionCallID(end)]
}

func (r IRReader) IndexUses(span IndexUseRange) []IndexUseRecord {
	end := uint64(span.Start) + uint64(span.Count)
	if r.store == nil || span.Start == 0 || end > uint64(len(r.store.indexes)) {
		return nil
	}
	return r.store.indexes[span.Start:IndexUseID(end)]
}

func (r IRReader) FormTarget(id FormTargetID) (FormTargetRecord, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.formTargets) {
		return FormTargetRecord{}, false
	}
	return r.store.formTargets[id], true
}

func (r IRReader) FormParts(span FormPartRange) []FormPartRecord {
	end := uint64(span.Start) + uint64(span.Count)
	if r.store == nil || span.Start == 0 || end > uint64(len(r.store.formParts)) {
		return nil
	}
	return r.store.formParts[span.Start:FormPartID(end)]
}

func (r IRReader) Declaration(id DeclarationID) (DeclarationSyntax, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.declarations) {
		return DeclarationSyntax{}, false
	}
	return r.store.declarations[id], true
}

func (r IRReader) FunctionHeader(id FunctionHeaderID) (FunctionHeader, bool) {
	if r.store == nil || id == 0 || int(id) >= len(r.store.functions) {
		return FunctionHeader{}, false
	}
	return r.store.functions[id], true
}

func (r IRReader) Expr(id ExprID) (ExprNode, bool) {
	if r.store == nil {
		return ExprNode{}, false
	}
	return r.store.expressions.Node(id)
}

func (r IRReader) ExprArgs(node ExprNode) []ExprID {
	if r.store == nil {
		return nil
	}
	return r.store.expressions.Args(node)
}

func (r IRReader) ExprArg(index int) ExprID {
	if r.store == nil {
		return 0
	}
	return r.store.expressions.Arg(index)
}

func (r IRReader) ExprArgSpan(start, count uint32) []ExprID {
	if r.store == nil {
		return nil
	}
	return r.store.expressions.ArgSpan(start, count)
}

func (r IRReader) ExprNodeCount() int {
	if r.store == nil {
		return 0
	}
	return r.store.expressions.NodeCount()
}

func (r IRReader) ExprArgCount() int {
	if r.store == nil {
		return 0
	}
	return r.store.expressions.ArgCount()
}

func (r IRReader) SymbolCount() int {
	if r.store == nil {
		return 0
	}
	return r.store.expressions.SymbolCount()
}

func (r IRReader) Symbol(id SymbolID) string {
	if r.store == nil {
		return ""
	}
	return r.store.expressions.Symbol(id)
}

func (r IRReader) StatementCount() int {
	if r.store == nil {
		return 0
	}
	return int(r.store.statementN)
}
