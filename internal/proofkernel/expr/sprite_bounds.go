package expr

func SpriteRectangleOutsideImageLimits(x, y, width, height int, profile EngineProfile) bool {
	endX, endY := int32(x)+int32(width), int32(y)+int32(height)
	modern := x >= 8192 || y >= 8192 || endX <= 0 || endY <= 0
	legacy := endX < 0 || endY < 0 || endX > 8192 || endY > 8192
	switch profile {
	case EngineEmueraEM:
		return modern
	case EngineEmuera1824:
		return legacy
	default:
		return modern && legacy
	}
}
