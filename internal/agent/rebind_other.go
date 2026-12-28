//go:build !linux && !darwin

package agent

import (
	"context"
	"fmt"
)

func replaceManagedBinding(context.Context, Config, func() error) error {
	return fmt.Errorf("managed recovery requires Linux or macOS")
}
