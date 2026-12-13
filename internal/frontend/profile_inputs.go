package frontend

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// ProfileInputSet describes the files and traversed directories used by an analysis.
type ProfileInputSet struct {
	Paths            []string
	Directories      []string
	Collisions       map[string]bool
	Opaque           map[string]bool
	UserTableUnknown bool
	UserTables       []ProfileUserTableUncertainty
	LazyProblems     []model.LazyProblem
}

type ProfileUserTableUncertainty struct {
	Path, Variable                    string
	Dimension                         int
	Explicit, ERD                     bool
	PrimaryExcluded, CompanionUnknown bool
}

// ProfileInputs uses the analyzer's input-loading phase without building source IR.
func ProfileInputs(root string) (ProfileInputSet, error) {
	config, err := ResolveConfig(root, model.Config{})
	if err != nil {
		return ProfileInputSet{}, err
	}
	result, err := Analyze(Request{
		Root: root, Engine: config.Engine, Encoding: config.Encoding, Excludes: config.Exclude,
		Defines: config.Defines, Debug: config.Debug, CollectInputs: true, inventoryOnly: true,
	})
	if err != nil {
		return ProfileInputSet{}, err
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA000" {
			return ProfileInputSet{}, fmt.Errorf("%s", candidate.Message)
		}
	}
	directories := result.inputDirectories
	base := projectDir(root)
	for _, path := range result.Inputs {
		relative, err := filepath.Rel(base, path)
		if err != nil {
			continue
		}
		first, _, _ := strings.Cut(filepath.ToSlash(relative), "/")
		if !strings.EqualFold(first, "CSV") {
			continue
		}
		directory := filepath.Join(base, first)
		if info, err := os.Stat(directory); err == nil && info.IsDir() {
			directories = append(directories, directory)
		}
	}
	return ProfileInputSet{
		Paths: result.Inputs, Directories: directories, Collisions: result.inputCollisions, Opaque: result.inputOpaque,
		UserTableUnknown: result.inputUserTableUnknown, UserTables: result.inputUserTables,
		LazyProblems: result.Project.LoaderFacts().Lazy.Problems,
	}, nil
}
