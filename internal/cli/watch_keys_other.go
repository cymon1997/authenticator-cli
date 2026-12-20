//go:build !linux && !darwin

package cli

// watchKeys: no key reading off the two target OSes; Ctrl-C still quits.
func watchKeys() (<-chan struct{}, func()) { return make(chan struct{}), func() {} }
