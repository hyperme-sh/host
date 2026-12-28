package certmeasure

import (
	"debug/macho"
	"fmt"
	"io"
	"os"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

// The collector already holds the exact file checked against Plane's SHA256.
// Also authenticate its role and channel against independently installed trust.
func verifyMetalBench(binary *os.File, digest string) error {
	channel, key, fingerprints := update.InstalledMacUpdateTrust()
	if len(key) == 0 || len(fingerprints) == 0 {
		return fmt.Errorf("missing Metal signing trust")
	}
	path := binary.Name() + "." + channel + ".sig"
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return fmt.Errorf("missing or invalid Metal signature")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sig, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(sig) > 65536 {
		return fmt.Errorf("invalid Metal signature")
	}
	message := []byte("hypermesh-metal-v1\n" + channel + "\nllama-bench\n" + digest + "\n")
	if err := update.VerifySignature(message, sig, key, fingerprints); err != nil {
		return err
	}
	image, err := macho.NewFile(binary)
	if err != nil || image.Cpu != macho.CpuArm64 || image.Type != macho.TypeExec {
		return fmt.Errorf("expected an arm64 Mach-O executable")
	}
	return nil
}
