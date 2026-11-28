//go:build windows

package vault

import "os"

// checkOwnedByMe cannot compare POSIX owners on Windows, where file ownership
// is an ACL question. The mode checks in the callers still apply; the owner
// check is skipped rather than guessed.
func checkOwnedByMe(string, os.FileInfo) error { return nil }
