package initial

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (e *Engine) applyLoaderOutputMutation(functionName, name string, reader expr.Reader, args []model.ExprID, constants, mutationConstants map[string]int) {
	if name == "DT_SELECT" {
		if e.additionalResourceState(name, reader, args) == loaderResourceAbsent {
			return
		}
		if len(args) == 4 {
			if node, ok := reader.Expr(args[3]); ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
				target := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
				e.invalidateLoaderMutation(functionName, target, constants)
				delete(mutationConstants, target)
			}
			return
		}
		e.invalidateGlobalLoaderMutation("RESULT", constants)
		delete(mutationConstants, "RESULT")
		return
	}
	var target string
	if name == "REGEXPMATCH" && len(args) == 4 {
		node, ok := reader.Expr(args[2])
		if ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
			target = e.host.Policy().Variable(reader.Symbol(node.Symbol()))
		}
	}
	if target != "" {
		e.invalidateLoaderMutation(functionName, target, constants)
		delete(mutationConstants, target)
	}
	if name != "MAP_GETKEYS" || e.additionalResourceState(name, reader, args) == loaderResourceAbsent {
		return
	}
	if len(args) != 2 && len(args) != 3 {
		return
	}
	flag := 1
	if len(args) == 2 {
		result := expr.EvaluateID(reader, args[1], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !result.Known || result.Fault != "" {
			e.invalidateGlobalLoaderMutation("RESULT", constants)
			delete(mutationConstants, "RESULT")
			return
		}
		flag = result.Value
	} else if len(args) == 3 {
		result := expr.EvaluateID(reader, args[2], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !result.Known || result.Fault != "" {
			e.invalidateGlobalLoaderMutation("RESULT", constants)
			delete(mutationConstants, "RESULT")
			return
		}
		flag = result.Value
	}
	if flag != 0 {
		e.invalidateGlobalLoaderMutation("RESULT", constants)
		delete(mutationConstants, "RESULT")
	}
}

func isGuardedLoaderResource(name string) bool {
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_COLUMN_ADD", "DT_TOXML":
		return true
	default:
		return false
	}
}

func graphicsInvalidResourceID(name string, reader expr.Reader, args []model.ExprID) bool {
	if len(name) < 2 || name[0] != 'G' || len(args) == 0 {
		return false
	}
	if _, ok := additionalResourceGuardFor(name, len(args)); !ok {
		if _, ok := multiResourceArgumentPlanFor(name); !ok {
			return false
		}
	}
	id, known := literalInteger(reader, args[0])
	return known && (id < 0 || id > int64(1<<31-1))
}

func graphicsCreationWidthPlan(name string, reader expr.Reader, args []model.ExprID, state loaderResourceState) ([]int, int, bool, bool) {
	if name != "GCREATE" || len(args) < 3 || state != loaderResourceAbsent {
		return nil, 0, false, false
	}
	width, known := literalInteger(reader, args[1])
	if !known {
		return []int{0, 1}, 2, false, true
	}
	if width < -(int64(1)<<31) || width > int64(1<<31-1) {
		return []int{0, 1}, len(args), true, true
	}
	if width <= 0 || width > maxGraphicsImageSize {
		return []int{0, 1, 2}, len(args), true, true
	}
	return nil, 0, false, false
}

func (e *Engine) visitAdditionalResourceArguments(name string, reader expr.Reader, args []model.ExprID, visit func(model.ExprID), invalidate func(model.ExprID)) {
	state := e.additionalResourceState(name, reader, args)
	order, prefix, ok := additionalResourceGuardOrder(name, len(args), state)
	if !ok || len(order) == 0 {
		return
	}
	if state == loaderResourceAbsent {
		for _, index := range prefix {
			visit(args[index])
		}
		return
	}
	if state == loaderResourceUnknown {
		visit(args[0])
		for _, index := range order {
			if index != 0 {
				invalidate(args[index])
			}
		}
		return
	}
	if name == "MAP_GETKEYS" {
		visit(args[0])
		if len(args) == 3 {
			visit(args[2])
		} else if len(args) > 1 {
			visit(args[1])
		}
		return
	}
	if strings.HasPrefix(name, "G") && !isGraphicsCreation(name) {
		visit(args[0])
		for index := 1; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	}
	switch name {
	case "DT_COLUMN_NAMES":
		visit(args[0])
		return
	case "DT_SELECT":
		for index := 0; index < len(args) && index < 3; index++ {
			visit(args[index])
		}
		return
	case "DT_ROW_REMOVE":
		visit(args[0])
		if len(args) == 3 {
			visit(args[2])
		} else if len(args) > 1 {
			visit(args[1])
		}
		return
	case "DT_ROW_ADD":
		visit(args[0])
		for index := 1; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	case "DT_ROW_SET":
		for index := 0; index < len(args) && index < 2; index++ {
			visit(args[index])
		}
		if e.dtTableShapeState(reader, args) == loaderResourcePresent {
			return
		}
		for index := 2; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	}
	if name == "DT_CELL_SET" && e.dtTableShapeState(reader, args) == loaderResourcePresent {
		for _, index := range order {
			if index != 3 {
				visit(args[index])
			}
		}
		return
	}
	if name == "DT_CELL_SET" {
		for _, index := range order {
			if index == 3 {
				invalidate(args[index])
			} else {
				visit(args[index])
			}
		}
		return
	}
	for _, index := range order {
		visit(args[index])
	}
}

func (e *Engine) visitLoaderResourceArguments(functionName, name string, reader expr.Reader, args []model.ExprID, constants, mutationConstants map[string]int, number func(model.ExprID) expr.Result, visit, invalidate func(model.ExprID), faulted func() bool, fail, opaque func()) {
	probeOrder := NativeLoaderArgumentOrder(name, len(args))
	evaluated := make(map[int]bool, len(probeOrder))
	keyPosition := -1
	for index, argument := range probeOrder {
		if argument == 0 {
			keyPosition = index
			break
		}
		if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, argument, mutationConstants) {
			evaluated[argument] = true
			continue
		}
		if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, argument, mutationConstants) {
			invalidate(args[argument])
			evaluated[argument] = true
			continue
		}
		visit(args[argument])
		evaluated[argument] = true
		if faulted() {
			return
		}
		if strings.HasPrefix(name, "XML_REPLACE") && (len(args) == 2 && argument == 1 || len(args) >= 3 && argument == 2) {
			payload, known := e.loaderPureStringValue(functionName, reader, args[argument], mutationConstants)
			if known && literal.XMLDocumentInvalid(payload) {
				fail()
				return
			}
			if !known || !literal.XMLDocumentValid(payload) {
				for _, next := range probeOrder[index+1:] {
					invalidate(args[next])
				}
				opaque()
				return
			}
		}
	}
	if keyPosition < 0 {
		for _, argument := range probeOrder {
			visit(args[argument])
		}
		return
	}
	visit(args[0])
	if faulted() {
		return
	}
	evaluated[0] = true
	state := e.loaderResourceState(name, reader, args)
	if state == loaderResourceUnknown && xmlInlineResourceName(name, len(args)) && e.loaderArgumentString(functionName, reader, args[0]) {
		if document, known := e.loaderPureStringValue(functionName, reader, args[0], mutationConstants); known && literal.XMLDocumentValid(document) {
			state = loaderResourcePresent
		}
	}
	order := NativeLoaderResourceOrder(name, len(args), state)
	if state == loaderResourceUnknown {
		for _, index := range order {
			if !evaluated[index] && !e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
				if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
					invalidate(args[index])
					continue
				}
				invalidate(args[index])
			}
		}
		if name == "DT_COLUMN_ADD" && e.loaderColumnAddMayAbort(functionName, reader, args, mutationConstants, true) {
			opaque()
		}
		return
	}
	if name == "DT_COLUMN_ADD" && state == loaderResourcePresent && len(args) > 1 {
		visit(args[1])
		if faulted() {
			return
		}
		table, tableOK := reader.Expr(args[0])
		known, present := false, false
		columnName, columnKnown := e.loaderPureStringValue(functionName, reader, args[1], mutationConstants)
		if tableOK && columnKnown && table.Kind == model.ExprString && !table.FormattedDynamic() {
			present, known = e.LoaderColumnPresence(reader.Symbol(table.Symbol()), columnName)
		}
		if !known {
			for _, arg := range args[2:] {
				invalidate(arg)
			}
			if e.loaderColumnAddMayAbort(functionName, reader, args, mutationConstants, false) {
				opaque()
			}
			return
		}
		if present || len(args) < 3 {
			return
		}
		valid, typeKnown := false, false
		if e.loaderArgumentString(functionName, reader, args[2]) {
			value, ok := e.loaderStringExpression(functionName, reader, args[2], number, visit, faulted, fail, opaque)
			valid, typeKnown = expr.DataTableColumnTypeValid(value), ok
		} else {
			value := number(args[2])
			valid, typeKnown = expr.DataTableColumnNumberValid(value.Value), value.Known && value.Fault == ""
		}
		if faulted() {
			return
		}
		if typeKnown && !valid {
			fail()
			return
		}
		if !typeKnown {
			for _, arg := range args[3:] {
				invalidate(arg)
			}
			opaque()
			return
		}
		for _, arg := range args[3:] {
			visit(arg)
		}
		return
	}
	if xmlLoaderHasPath(name, len(args)) {
		selection, known := xmlLoaderPathSelection(name, reader, args)
		if !known || selection == literal.XMLSelectionEmpty && xmlPathEmptySkips(name) {
			pathSeen := false
			for _, index := range order {
				if !evaluated[index] {
					if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
						invalidate(args[index])
					} else if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
						// The runtime consumes the array identity without evaluating its selector.
					} else if pathSeen {
						invalidate(args[index])
					} else {
						visit(args[index])
					}
				}
				if index == 1 {
					pathSeen = true
					if selection == literal.XMLSelectionEmpty && xmlPathEmptySkips(name) {
						return
					}
				}
			}
			return
		}
	}
	for _, index := range order {
		if !evaluated[index] && !e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
			if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
				invalidate(args[index])
				continue
			}
			visit(args[index])
		}
	}
}

func (e *Engine) loaderColumnAddMayAbort(functionName string, reader expr.Reader, args []model.ExprID, constants map[string]int, includeColumn bool) bool {
	start := 2
	if includeColumn {
		start = 1
	}
	for _, arg := range args[start:] {
		if e.loaderArgumentMayAbort(functionName, reader, arg) {
			return true
		}
	}
	if len(args) < 3 {
		return false
	}
	if e.loaderArgumentString(functionName, reader, args[2]) {
		value, known := e.loaderPureStringValue(functionName, reader, args[2], constants)
		return !known || !expr.DataTableColumnTypeValid(value)
	}
	value := expr.EvaluateID(reader, args[2], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	return !value.Known || value.Fault != "" || !expr.DataTableColumnNumberValid(value.Value)
}

func xmlLoaderPathSelection(name string, reader expr.Reader, args []model.ExprID) (literal.XMLSelection, bool) {
	if len(args) < 2 || !strings.HasPrefix(name, "XML_") || strings.HasSuffix(name, "_BYNAME") || name == "XML_REPLACE" && len(args) == 2 {
		return literal.XMLSelectionUnknown, false
	}
	document, documentOK := reader.Expr(args[0])
	path, pathOK := reader.Expr(args[1])
	if !documentOK || !pathOK || document.Kind != model.ExprString || path.Kind != model.ExprString {
		return literal.XMLSelectionUnknown, false
	}
	if document.FormattedDynamic() || path.FormattedDynamic() {
		return literal.XMLSelectionUnknown, false
	}
	documentText := reader.Symbol(document.Symbol())
	if !literal.XMLDocumentValid(documentText) {
		return literal.XMLSelectionUnknown, false
	}
	selection := literal.XMLPathSelection(documentText, reader.Symbol(path.Symbol()))
	return selection, selection != literal.XMLSelectionUnknown
}

func xmlLoaderHasPath(name string, count int) bool {
	if name == "XML_REPLACE" && count == 2 {
		return false
	}
	return strings.HasPrefix(name, "XML_")
}

func xmlPathEmptySkips(name string) bool {
	switch name {
	case "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME",
		"XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return true
	default:
		return false
	}
}
