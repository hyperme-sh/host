//go:build linux || darwin

package agent

import (
	"context"
	"github.com/FyberLabs/hypermesh-host/internal/machineidentity"
)

func replaceManagedBinding(ctx context.Context, c Config, submit func() error) error {
	scope := c.scope()
	return (machineidentity.Provider{Path: machineIdentityPath(c)}).ReplaceManagedBinding(ctx, scope.Plane, scope.TenantID, scope.DeviceID, submit)
}
