package models

import "strings"

// sanitizeText removes NUL bytes and invalid UTF-8 so agent supplied text can be
// stored in PostgreSQL text columns. Windows Installer output can be UTF-16 and
// is often reported with embedded NUL bytes, which PostgreSQL rejects with
// SQLSTATE 22021 and would otherwise discard the whole deployment result.
func sanitizeText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ToValidUTF8(s, "\uFFFD")
}
