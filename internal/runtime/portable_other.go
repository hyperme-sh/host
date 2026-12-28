//go:build !linux

package runtime

func portableAccess(string, string, string, ...string) []string { return nil }
