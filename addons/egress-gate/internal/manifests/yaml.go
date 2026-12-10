package manifests

// Minimal block-YAML subset parser for the reference manifests: maps,
// block sequences, block sequence items that are inline maps ("- key: value"),
// and quoted/bare scalars. No anchors, flow collections, or multi-line
// scalars -- the deploy/ manifests intentionally avoid them.

import (
	"strings"
)

type yamlLine struct {
	indent int
	text   string
}

// parseYAML parses a block-YAML document into map[string]any / []any / string.
func parseYAML(src string) any {
	var lines []yamlLine
	for _, raw := range strings.Split(src, "\n") {
		s := stripYAMLComment(raw)
		if strings.TrimSpace(s) == "" {
			continue
		}
		indent := len(s) - len(strings.TrimLeft(s, " "))
		lines = append(lines, yamlLine{indent: indent, text: s[indent:]})
	}
	if len(lines) == 0 {
		return nil
	}
	pos := 0
	return parseNode(&pos, lines)
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

// splitKey splits "key: value" (or a bare "key:") outside of quotes.
func splitKey(text string) (key, value string, ok bool) {
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ':' && (i == len(text)-1 || text[i+1] == ' ') {
			return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true
		}
	}
	return "", "", false
}

func isSeqItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func parseNode(pos *int, lines []yamlLine) any {
	if isSeqItem(lines[*pos].text) {
		return parseSeq(pos, lines)
	}
	return parseMap(pos, lines, lines[*pos].indent)
}

func parseMap(pos *int, lines []yamlLine, indent int) map[string]any {
	out := map[string]any{}
	for *pos < len(lines) && lines[*pos].indent == indent {
		text := lines[*pos].text
		if isSeqItem(text) {
			break
		}
		key, rest, ok := splitKey(text)
		if !ok {
			panic("manifests: cannot parse YAML line: " + text)
		}
		*pos++
		if rest == "" {
			if *pos < len(lines) && (lines[*pos].indent > indent ||
				(lines[*pos].indent == indent && isSeqItem(lines[*pos].text))) {
				out[key] = parseNode(pos, lines)
			} else {
				out[key] = nil
			}
			continue
		}
		out[key] = parseScalar(rest)
	}
	return out
}

func parseSeq(pos *int, lines []yamlLine) []any {
	indent := lines[*pos].indent
	var out []any
	for *pos < len(lines) && lines[*pos].indent == indent && isSeqItem(lines[*pos].text) {
		rest := strings.TrimPrefix(lines[*pos].text, "-")
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			*pos++
			if *pos < len(lines) && lines[*pos].indent > indent {
				out = append(out, parseNode(pos, lines))
			} else {
				out = append(out, nil)
			}
			continue
		}
		if _, _, ok := splitKey(rest); ok {
			// Inline map item ("- key: value"): rewrite as a mapping line at
			// the content indent and let parseMap consume continuation lines.
			lines[*pos] = yamlLine{indent: indent + 2, text: rest}
			out = append(out, parseMap(pos, lines, indent+2))
			continue
		}
		*pos++
		out = append(out, parseScalar(rest))
	}
	return out
}

func parseScalar(s string) any {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
