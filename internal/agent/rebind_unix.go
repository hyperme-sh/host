//go:build linux || darwin

package agent

import (
	"context"
	"github.com/FyberLabs/hypermesh-host/internal/machineidentity"
)

func resetManagedBinding(ctx context.Context, c Config) error {
	scope := c.scope()
	return (machineidentity.Provider{Path: machineIdentityPath(c)}).ResetManagedBinding(ctx, scope.Plane, scope.TenantID, scope.DeviceID)
}
