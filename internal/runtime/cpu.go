package runtime

import "strings"

// CPU uses the same digest-pinned, read-only, network-isolated model container
// as CUDA, without accelerator passthrough. It is an explicit backend choice,
// never an automatic fallback for a requested accelerator.
func NewCPU() *NVIDIA { return &NVIDIA{Docker: "docker", cpu: true} }

func CPUStartArgs(spec Spec, ref string) []string {
	command := strings.Replace(llamaServerCommand, "exec llama-server ", "exec llama-server --n-gpu-layers 0 ", 1)
	return containerStartArgs(spec, ref, command)
}
