//go:build !linux && !darwin

package agent

import (
	"context"
	"fmt"
)

func resetManagedBinding(context.Context, Config) error {
	return fmt.Errorf("managed recovery requires Linux or macOS")
}
