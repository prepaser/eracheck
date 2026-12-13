package defaults

import "github.com/prepaser/eracheck/internal/model"

type resourceState uint8

const (
	resourceUnknown resourceState = iota
	resourceAbsent
	resourcePresent
)

func (e *Engine) resourceStateFor(name string, store *model.ExprStore, args []model.ExprID) resourceState {
	if len(args) == 0 {
		return resourceUnknown
	}
	value, ok := resourceLiteralKey(store, args[0])
	if !ok {
		return resourceUnknown
	}
	if e.Initial != nil {
		present, known := e.Initial.LoaderResourcePresence(name, value)
		if !known {
			return resourceUnknown
		}
		if present {
			return resourcePresent
		}
		return resourceAbsent
	}
	return resourceAbsent
}

func resourceGuarded(name string) bool {
	switch name {
	case "MAP_HAS", "MAP_GET", "MAP_GETKEYS", "MAP_REMOVE", "MAP_SET", "MAP_TOXML", "MAP_FROMXML",
		"DT_NOCASE", "DT_CLEAR", "DT_COLUMN_EXIST", "DT_COLUMN_NAMES", "DT_COLUMN_REMOVE",
		"DT_ROW_ADD", "DT_ROW_REMOVE", "DT_ROW_SET", "DT_SELECT", "DT_CELL_SET", "DT_CELL_GET",
		"DT_CELL_GETS", "DT_CELL_ISNULL", "DT_TOXML":
		return true
	default:
		return false
	}
}
