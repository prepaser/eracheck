package testsupport

import (
	"io/fs"
	"os"
)

func WriteFile(path string, data []byte, permission fs.FileMode) error {
	return os.WriteFile(path, data, permission)
}
