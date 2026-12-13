package check

func spriteRectangleOutsideImageLimits(x, y, width, height int, engine string) bool {
	endX, endY := int32(x)+int32(width), int32(y)+int32(height)
	modern := x >= graphicsImageSize || y >= graphicsImageSize || endX <= 0 || endY <= 0
	legacy := endX < 0 || endY < 0 || endX > graphicsImageSize || endY > graphicsImageSize
	switch engine {
	case "emuera-em":
		return modern
	case "emuera-1824":
		return legacy
	default:
		return modern && legacy
	}
}
