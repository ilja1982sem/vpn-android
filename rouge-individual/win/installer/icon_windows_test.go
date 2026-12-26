//go:build windows

package main

import (
	"bytes"
	"os"
	"regexp"
	"testing"
)

func TestShortcutIconCacheKey(t *testing.T) {
	name := iconFilename(icon)
	if !regexp.MustCompile("^rouge-[0-9a-f]{16}\\.ico$").MatchString(name) || name == iconFilename([]byte("previous artwork")) {
		t.Fatal("shortcut icon name is not content-addressed")
	}
	b, err := os.ReadFile("../rouge.ico")
	if err != nil || !bytes.Equal(icon, b) { t.Fatal("installer icon differs from main app") }
}
