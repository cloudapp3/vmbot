package guard

import "strings"

var htmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
)

// EscapeHTML escapes user-controlled strings for Telegram HTML parse_mode.
func EscapeHTML(s string) string {
	return htmlEscaper.Replace(s)
}
