//go:build !darwin

package update

func VerifyInstalled(checksums, sig, pubkey []byte, allow []string) error {
	return GPGVerify(checksums, sig, pubkey, allow)
}
