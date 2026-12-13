package model

import "unsafe"

// StorageFootprint describes retained backing storage. Bytes is an estimate
// based on allocated slice capacity and owned string bytes; map buckets are
// deliberately excluded because the runtime does not expose their capacity.
type StorageFootprint struct {
	Len   uint64
	Cap   uint64
	Bytes uint64
}

// IRFootprint reports the model-owned storage retained by one reader.
type IRFootprint struct {
	ExprNodes      StorageFootprint
	ExprArgs       StorageFootprint
	Symbols        StorageFootprint
	Statements     StorageFootprint
	Details        StorageFootprint
	Operands       StorageFootprint
	Assignments    StorageFootprint
	Cases          StorageFootprint
	Calls          StorageFootprint
	Indexes        StorageFootprint
	FormTargets    StorageFootprint
	FormParts      StorageFootprint
	Declarations   StorageFootprint
	Functions      StorageFootprint
	SourceText     StorageFootprint
	OwnedText      StorageFootprint
	StatementPages uint64
}

func (f IRFootprint) EstimatedBytes() uint64 {
	return f.ExprNodes.Bytes + f.ExprArgs.Bytes + f.Symbols.Bytes + f.Statements.Bytes +
		f.Details.Bytes + f.Operands.Bytes + f.Assignments.Bytes + f.Cases.Bytes +
		f.Calls.Bytes + f.Indexes.Bytes + f.FormTargets.Bytes + f.FormParts.Bytes +
		f.Declarations.Bytes + f.Functions.Bytes + f.SourceText.Bytes + f.OwnedText.Bytes
}

// FlowFootprint reports the compact flow projections retained after frontend
// source lines and function ranges have been released.
type FlowFootprint struct {
	Lines     StorageFootprint
	Functions StorageFootprint
}

func (f FlowFootprint) EstimatedBytes() uint64 {
	return f.Lines.Bytes + f.Functions.Bytes
}

func (r IRReader) Footprint() IRFootprint {
	if r.store == nil {
		return IRFootprint{}
	}
	s := r.store
	statements := StorageFootprint{Len: uint64(s.statementN)}
	for _, page := range s.statements {
		statements.Cap += uint64(cap(page))
	}
	statements.Bytes = statements.Cap * uint64(unsafe.Sizeof(StatementRecord{}))
	return IRFootprint{
		ExprNodes:      footprintSlice(s.expressions.nodes, unsafe.Sizeof(ExprNode{})),
		ExprArgs:       footprintSlice(s.expressions.args, unsafe.Sizeof(ExprID(0))),
		Symbols:        symbolFootprint(s.expressions.symbols),
		Statements:     statements,
		Details:        footprintSlice(s.details, unsafe.Sizeof(StatementDetail{})),
		Operands:       footprintSlice(s.operands, unsafe.Sizeof(OperandRecord{})),
		Assignments:    footprintSlice(s.assignments, unsafe.Sizeof(AssignmentRecord{})),
		Cases:          footprintSlice(s.cases, unsafe.Sizeof(CaseClauseRecord{})),
		Calls:          footprintSlice(s.calls, unsafe.Sizeof(ExpressionCallRecord{})),
		Indexes:        footprintSlice(s.indexes, unsafe.Sizeof(IndexUseRecord{})),
		FormTargets:    footprintSlice(s.formTargets, unsafe.Sizeof(FormTargetRecord{})),
		FormParts:      footprintSlice(s.formParts, unsafe.Sizeof(FormPartRecord{})),
		Declarations:   footprintSlice(s.declarations, unsafe.Sizeof(DeclarationSyntax{})),
		Functions:      footprintSlice(s.functions, unsafe.Sizeof(FunctionHeader{})),
		SourceText:     textFootprint(s.sources),
		OwnedText:      textFootprint(s.ownedText),
		StatementPages: uint64(len(s.statements)),
	}
}

func (f FlowFile) Footprint() FlowFootprint {
	return FlowFootprint{
		Lines:     footprintSlice(f.lines, unsafe.Sizeof(FlowLine(0))),
		Functions: footprintSlice(f.functions, unsafe.Sizeof(FlowFunctionRange{})),
	}
}

func footprintSlice[T any](values []T, size uintptr) StorageFootprint {
	return StorageFootprint{
		Len: uint64(len(values)), Cap: uint64(cap(values)),
		Bytes: uint64(cap(values)) * uint64(size),
	}
}

func symbolFootprint(symbols Symbols) StorageFootprint {
	return textFootprint(symbols.values)
}

func textFootprint(values []string) StorageFootprint {
	bytes := uint64(cap(values)) * uint64(unsafe.Sizeof(""))
	for _, value := range values {
		bytes += uint64(len(value))
	}
	return StorageFootprint{Len: uint64(len(values)), Cap: uint64(cap(values)), Bytes: bytes}
}
