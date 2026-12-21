//go:build !darwin && !linux

package main

import "errors"

func enableRawInput(_ int) (func(), error) {
	return nil, errors.New("raw input not supported on this platform")
}
