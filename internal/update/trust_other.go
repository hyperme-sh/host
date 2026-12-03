//go:build !darwin

package update

func InstalledMacUpdateTrust() (string, []byte, []string) {
	return "", nil, nil
}
