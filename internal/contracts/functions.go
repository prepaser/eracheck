package contracts

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func EventFunction(name string) bool {
	return EventFunctionExact(strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())))
}

func EventFunctionExact(name string) bool {
	switch name {
	case "EVENTFIRST", "EVENTTRAIN", "EVENTSHOP", "EVENTBUY", "EVENTCOM", "EVENTTURNEND", "EVENTCOMEND", "EVENTEND", "EVENTLOAD":
		return true
	}
	return false
}

func SystemFunction(name string) bool {
	return SystemFunctionExact(strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())))
}

func SystemFunctionExact(name string) bool {
	switch name {
	case "EVENTFIRST", "EVENTTRAIN", "EVENTSHOP", "EVENTBUY", "EVENTCOM", "EVENTTURNEND", "EVENTCOMEND", "EVENTEND",
		"SHOW_STATUS", "SHOW_USERCOM", "USERCOM", "SOURCE_CHECK", "CALLTRAINEND", "SHOW_JUEL", "SHOW_ABLUP_SELECT",
		"USERABLUP", "SHOW_SHOP", "SAVEINFO", "USERSHOP", "EVENTLOAD", "TITLE_LOADGAME", "SYSTEM_AUTOSAVE",
		"SYSTEM_TITLE", "SYSTEM_LOADEND":
		return true
	}
	for _, prefix := range []string{"COM", "COM_ABLE", "ABLUP"} {
		if suffix := strings.TrimPrefix(name, prefix); suffix != name && suffix != "" &&
			strings.IndexFunc(suffix, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			return true
		}
	}
	return false
}

func EventModifier(command string) bool {
	switch command {
	case "#SINGLE", "#LATER", "#PRI", "#ONLY":
		return true
	}
	return false
}
