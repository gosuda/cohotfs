//go:build !unix

package embed

import (
	"errors"
	"fmt"

	"github.com/gosuda/cohotfs/internal/store"
)

func openAndVerifyExistingShim(path string, maxBytes int64) ([]byte, error) {
	data, err := store.ReadFileNoFollow(path, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("immutable shim path %q is empty", path)
	}
	return data, nil
}

func syncDir(_ string) {}

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported)
}
