//go:build !linux && !darwin

package visorbridge

import (
	"context"
	"net/http"
	"os"
)

func trustedExecutable(string) error        { return refused }
func Load(string) (Config, error)           { return Config{}, refused }
func (*Bridge) Serve(context.Context) error { return refused }

func trustedConfiguration(string) error { return refused }

func serveSocket(context.Context, string, uint32, http.Handler) error { return refused }
func controllerStateDir(string) error                                 { return refused }

func openControllerDirectory(string) (*os.File, error)        { return nil, refused }
func openControllerRecord(*os.File, string) (*os.File, error) { return nil, refused }
