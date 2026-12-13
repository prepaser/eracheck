package initial

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

// additionalResourceGuard describes native calls whose first argument names a
// mutable resource. The runtime evaluates only that key before returning when
// the resource is absent.
type additionalResourceGuard struct {
	family string
	order  []int
}

func additionalResourceGuardFor(name string, count int) (additionalResourceGuard, bool) {
	var order []int
	switch name {
	case "GCREATE", "GCREATEFROMFILE", "GLOAD":
		order = resourceAllOrder(count)
	case "MAP_GET", "MAP_GETKEYS", "MAP_HAS", "MAP_REMOVE":
		order = resourceAllOrder(count)
	case "MAP_SET":
		order = []int{0, 1, 2}
	case "MAP_FROMXML":
		order = []int{0, 1}
	case "DT_CELL_SET":
		order = []int{0, 4, 1, 2, 3}
	case "DT_CLEAR", "DT_COLUMN_EXIST", "DT_COLUMN_NAMES", "DT_COLUMN_REMOVE", "DT_NOCASE":
		order = []int{0, 1}
	case "DT_ROW_ADD", "DT_ROW_REMOVE", "DT_ROW_SET", "DT_SELECT":
		order = resourceAllOrder(count)
	case "GSETCOLOR", "GSETBRUSH", "GSETFONT", "GSETPEN", "GDASHSTYLE",
		"GDRAWG", "GDRAWGWITHMASK", "GDRAWGWITHROTATE", "GDRAWLINE", "GDRAWSPRITE",
		"GDRAWTEXT", "GGETCOLOR", "GGETBRUSH", "GWIDTH", "GHEIGHT":
		order = make([]int, count)
		for i := range order {
			order[i] = i
		}
	default:
		return additionalResourceGuard{}, false
	}
	return additionalResourceGuard{family: additionalResourceFamily(name), order: validLoaderArgumentOrder(order, count)}, true
}

func resourceAllOrder(count int) []int {
	order := make([]int, count)
	for i := range order {
		order[i] = i
	}
	return order
}

func additionalResourceFamily(name string) string {
	if len(name) >= 3 && name[:3] == "MAP" {
		return "map:"
	}
	if len(name) >= 2 && name[:2] == "DT" {
		return "dt:"
	}
	return "graphics:"
}

// additionalResourceGuardOrder returns native evaluation order and the
// absent-resource prefix. Unknown resources must invalidate the suffix rather
// than replay it as a definite mutation.
func additionalResourceGuardOrder(name string, count int, state loaderResourceState) ([]int, []int, bool) {
	guard, ok := additionalResourceGuardFor(name, count)
	if !ok {
		return nil, nil, false
	}
	if isGraphicsCreation(name) {
		if state == loaderResourcePresent {
			prefix := prefixOrder(guard.order, 0)
			return prefix, prefix, true
		}
		return guard.order, guard.order, true
	}
	if state == loaderResourceAbsent && len(guard.order) > 0 {
		return guard.order, guard.order[:1], true
	}
	return guard.order, guard.order, true
}

func isGraphicsCreation(name string) bool {
	switch name {
	case "GCREATE", "GCREATEFROMFILE", "GLOAD":
		return true
	default:
		return false
	}
}

func additionalResourceCreationState(name string) (string, loaderResourceState, bool) {
	switch name {
	case "MAP_CREATE":
		return "map:", loaderResourcePresent, true
	case "DT_CREATE":
		return "dt:", loaderResourcePresent, true
	case "GCREATE", "GCREATEFROMFILE", "GLOAD":
		return "graphics:", loaderResourceUnknown, true
	default:
		return "", loaderResourceUnknown, false
	}
}

// graphicsCreationState proves only the in-memory GCREATE path. File-backed
// operations still depend on the file and image decoder, so they remain
// unknown even when their arguments are literals.
func graphicsCreationState(name string, reader expr.Reader, args []model.ExprID, drawingMode string) loaderResourceState {
	if name != "GCREATE" || len(args) != 3 {
		return loaderResourceUnknown
	}
	if mode := strings.ToUpper(strings.TrimSpace(drawingMode)); mode == "" || mode == "WINAPI" {
		return loaderResourceUnknown
	}
	id, idOK := literalInteger(reader, args[0])
	width, widthOK := literalInteger(reader, args[1])
	height, heightOK := literalInteger(reader, args[2])
	if !idOK || id < 0 || id > math.MaxInt32 || !widthOK || !heightOK || width <= 0 || height <= 0 || width > maxGraphicsImageSize || height > maxGraphicsImageSize {
		return loaderResourceUnknown
	}
	return loaderResourcePresent
}

const maxGraphicsImageSize = 8192

func literalInteger(reader expr.Reader, id model.ExprID) (int64, bool) {
	node, ok := reader.Expr(id)
	if !ok || node.Kind != model.ExprInteger {
		return 0, false
	}
	return int64(node.Integer()), true
}

func additionalResourceGuardKey(name string, reader expr.Reader, args []model.ExprID) (string, bool) {
	guard, ok := additionalResourceGuardFor(name, len(args))
	if !ok || len(args) == 0 {
		return "", false
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return guard.family + reader.Symbol(node.Symbol()), true
	case model.ExprInteger:
		return guard.family + strconv.Itoa(node.Integer()), true
	default:
		return "", false
	}
}
