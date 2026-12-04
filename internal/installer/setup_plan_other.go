//go:build !darwin

package installer

import (
	"fmt"
	"io"
)

func runOtherSetupPlan(_ []string, _ io.Writer, diagnostic io.Writer) int {
	fmt.Fprintln(diagnostic, "plan-setup requires Linux or Apple silicon macOS")
	return 1
}
