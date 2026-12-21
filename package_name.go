package comsarif

import (
	"errors"
	"strings"
)

func validatePackageName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name {
		return errors.New("expected nonblank package name without surrounding whitespace")
	}
	return nil
}

func packageIdentity(name string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, name)
}
