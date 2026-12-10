package review

import (
	"bytes"
	"html"
	"net/url"
	"sort"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
	xnethtml "golang.org/x/net/html"
)

// removedImagePlaceholder replaces external image references defanged by
// SanitizeOutboundMarkdown. The '#'-only destination is a local fragment, so
// GitHub's Camo proxy never fetches it, while the visible alt text lets
// reviewers know something was stripped (EGR-15a).
const removedImagePlaceholder = "![image removed by agentrunner](#)"

// trustedImageHostSuffixes are the GitHub-owned hosts whose images Camo
// already serves from GitHub storage; image URLs on these hosts (or their
// subdomains) are never external and pass through unchanged. Every other
// absolute host is treated as external: once posted, Camo would fetch the URL
// server-side, leaking anything encoded in it to whoever controls the host.
var trustedImageHostSuffixes = []string{"github.com", "githubusercontent.com", "githubassets.com"}

// sanitizeMarkdownParser is a stateless CommonMark + GFM parser used to detect
// external images, locate protected code regions, and verify fail-closed
// post-conditions without hand-rolling a Markdown grammar.
var sanitizeMarkdownParser = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
)

// SanitizeOutboundMarkdown defangs external image references in
// agent-produced Markdown/HTML so a prompt-injected agent cannot smuggle a
// Camo image fetch (EGR-15a) through any GhPoster output body or the
// $GITHUB_STEP_SUMMARY trailer summary.
//
// Detection and post-verification use a full CommonMark + GFM parser (goldmark)
// paired with an HTML5 tokenizer (golang.org/x/net/html), covering inline
// Markdown images `![alt](url)`, reference-style images (`![alt][ref]`,
// `![ref][]`, `![ref]`, including multi-line and blockquote/list-nested
// definitions), and raw HTML `<img>` / `<source>` / `<image>` / `<video poster>`
// / `<input src>` tags (including `srcset`).
//
// Inputs with no external images in the parsed AST pass through byte-identical
// (leaving fenced code blocks, indented code blocks, inline code spans, plain
// reference links, and trusted/relative images untouched). When external images
// are present, they are surgically rewritten outside code regions and the
// result is re-parsed; if any external image still parses after surgical
// rewriting, a fail-closed fallback neutralizes it.
func SanitizeOutboundMarkdown(md string) string {
	if md == "" || !hasExternalImage(md) {
		return md
	}

	// Normalize line endings to LF before rewriting (GitHub renders CRLF/CR
	// identically to LF). Clean inputs already returned byte-identical above.
	out := md
	if strings.Contains(out, "\r") {
		out = strings.ReplaceAll(out, "\r\n", "\n")
		out = strings.ReplaceAll(out, "\r", "\n")
	}

	// Pass 1: rewrite raw HTML image tags located by the CommonMark parser
	// using the HTML5 tokenizer (handles quoted attributes, newlines, srcset,
	// and <picture><source> without regex/substring spoofing).
	out = rewriteHTMLImages(out)

	// Pass 2: defang external link reference definitions outside code regions.
	out = defangExternalLinkRefDefs(out)

	// Pass 3: rewrite inline Markdown images outside code regions.
	out = rewriteInlineMarkdownImages(out)

	// Pass 4 (fail-closed invariant): re-parse with goldmark + x/net/html.
	// If any exotic CommonMark/HTML construct still parses as an external
	// image, neutralize remaining image triggers outside code regions so no
	// parser differential can slip through.
	if hasExternalImage(out) {
		out = neutralizeRemainingExternalImages(out)
	}
	return out
}

// hasExternalImage reports whether CommonMark + GFM parsing of md yields any
// ast.Image or raw HTML image tag referencing an external URL.
func hasExternalImage(md string) bool {
	norm := normalizeLineEndings(md)
	src := []byte(norm)
	doc := sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	found := false
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering || found {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.Image:
			if isExternalImageURL(string(v.Destination)) {
				found = true
				return ast.WalkStop, nil
			}
		case *ast.HTMLBlock:
			if htmlContainsExternalImage(nodeLinesBytes(v, src)) {
				found = true
				return ast.WalkStop, nil
			}
		case *ast.RawHTML:
			if htmlContainsExternalImage(segmentsBytes(v.Segments, src)) {
				found = true
				return ast.WalkStop, nil
			}
		}
		return ast.WalkContinue, nil
	})
	if found {
		return true
	}
	// Catch HTML5 image tags that CommonMark does not classify as RawHTML
	// (e.g. form-feed `\f` after the tag name: `<img\fsrc="...">`) outside
	// protected code regions.
	protected := protectedCodeRanges(src, doc)
	return scanNonProtectedHTMLImages(norm, protected)
}

func normalizeLineEndings(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// scanNonProtectedHTMLImages reports whether any external HTML image tag starts
// outside protected code ranges (starting a fresh HTML5 tokenizer at each
// candidate `<tag` so unrelated tags like `<script>` cannot enter rawtext mode).
func scanNonProtectedHTMLImages(md string, protected [][2]int) bool {
	for i := 0; i < len(md); i++ {
		if md[i] != '<' || inProtectedRange(protected, i) || !hasExternalTagPrefix(md[i:]) {
			continue
		}
		z := xnethtml.NewTokenizer(strings.NewReader(md[i:]))
		tt := z.Next()
		if (tt == xnethtml.StartTagToken || tt == xnethtml.SelfClosingTagToken) && tokenHasExternalImage(z) {
			return true
		}
	}
	return false
}

// protectedCodeRanges returns sorted, merged byte ranges in src covered by
// fenced code blocks, indented code blocks, and inline code spans according
// to goldmark's AST.
func protectedCodeRanges(src []byte, doc ast.Node) [][2]int {
	var ranges [][2]int
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.FencedCodeBlock:
			lines := v.Lines()
			if lines.Len() > 0 {
				start := lines.At(0).Start
				stop := lines.At(lines.Len() - 1).Stop
				// Extend start backward to the beginning of the opening fence
				// line so info strings are also protected.
				if start > 0 {
					lineStart := bytes.LastIndexByte(src[:start-1], '\n') + 1
					start = lineStart
				}
				ranges = append(ranges, [2]int{start, stop})
			}
		case *ast.CodeBlock:
			lines := v.Lines()
			for i := 0; i < lines.Len(); i++ {
				seg := lines.At(i)
				ranges = append(ranges, [2]int{seg.Start, seg.Stop})
			}
		case *ast.CodeSpan:
			minStart, maxStop := -1, -1
			_ = ast.Walk(v, func(child ast.Node, cEntering bool) (ast.WalkStatus, error) {
				if !cEntering {
					return ast.WalkContinue, nil
				}
				if t, ok := child.(*ast.Text); ok {
					seg := t.Segment
					if minStart < 0 || seg.Start < minStart {
						minStart = seg.Start
					}
					if seg.Stop > maxStop {
						maxStop = seg.Stop
					}
				}
				return ast.WalkContinue, nil
			})
			if minStart >= 0 && maxStop >= minStart {
				// Expand to include the enclosing backtick delimiters.
				for minStart > 0 && src[minStart-1] == '`' {
					minStart--
				}
				for maxStop < len(src) && src[maxStop] == '`' {
					maxStop++
				}
				ranges = append(ranges, [2]int{minStart, maxStop})
			}
		}
		return ast.WalkContinue, nil
	})
	if len(ranges) <= 1 {
		return ranges
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i][0] != ranges[j][0] {
			return ranges[i][0] < ranges[j][0]
		}
		return ranges[i][1] < ranges[j][1]
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r[0] <= last[1] {
			if r[1] > last[1] {
				last[1] = r[1]
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

// inProtectedRange reports whether byte offset pos falls inside any sorted,
// non-overlapping protected code range.
func inProtectedRange(ranges [][2]int, pos int) bool {
	idx := sort.Search(len(ranges), func(i int) bool {
		return ranges[i][1] > pos
	})
	return idx < len(ranges) && pos >= ranges[idx][0]
}

// nodeLinesBytes concatenates the line segments of a block node from src.
func nodeLinesBytes(n ast.Node, src []byte) []byte {
	return segmentsBytes(n.Lines(), src)
}

func segmentsBytes(segs *text.Segments, src []byte) []byte {
	if segs == nil || segs.Len() == 0 {
		return nil
	}
	var buf bytes.Buffer
	for i := 0; i < segs.Len(); i++ {
		seg := segs.At(i)
		buf.Write(seg.Value(src))
	}
	return buf.Bytes()
}

// htmlContainsExternalImage tokenizes raw HTML with golang.org/x/net/html and
// reports whether any start or self-closing image-fetching tag carries an
// external URL.
func htmlContainsExternalImage(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	z := xnethtml.NewTokenizer(bytes.NewReader(raw))
	for {
		tt := z.Next()
		switch tt {
		case xnethtml.ErrorToken:
			return false
		case xnethtml.StartTagToken, xnethtml.SelfClosingTagToken:
			if tokenHasExternalImage(z) {
				return true
			}
		}
	}
}

// tokenHasExternalImage inspects the current StartTagToken or
// SelfClosingTagToken on z and reports whether it fetches an external image.
func tokenHasExternalImage(z *xnethtml.Tokenizer) bool {
	nameBytes, hasAttr := z.TagName()
	if !hasAttr {
		return false
	}
	tagName := strings.ToLower(string(nameBytes))
	switch tagName {
	case "img", "source", "image", "video", "input":
	default:
		return false
	}
	for {
		keyBytes, valBytes, more := z.TagAttr()
		key := strings.ToLower(string(keyBytes))
		val := string(valBytes)
		switch {
		case key == "src" && (tagName == "img" || tagName == "source" || tagName == "input"):
			if isExternalImageURL(val) {
				return true
			}
		case key == "srcset" && (tagName == "img" || tagName == "source"):
			for _, u := range srcsetURLs(val) {
				if isExternalImageURL(u) {
					return true
				}
			}
		case (key == "href" || key == "xlink:href") && tagName == "image":
			if isExternalImageURL(val) {
				return true
			}
		case key == "poster" && tagName == "video":
			if isExternalImageURL(val) {
				return true
			}
		}
		if !more {
			break
		}
	}
	return false
}

// srcsetURLs extracts candidate URLs from an HTML5 srcset attribute value
// (per WHATWG HTML §4.8.4.2.1), handling URLs that themselves contain commas
// as well as width/pixel-density descriptors.
func srcsetURLs(attr string) []string {
	var urls []string
	i := 0
	for i < len(attr) {
		// Skip leading ASCII whitespace and stray commas.
		for i < len(attr) && (isHTMLSpace(attr[i]) || attr[i] == ',') {
			i++
		}
		if i >= len(attr) {
			break
		}
		// Collect URL up to ASCII whitespace.
		start := i
		for i < len(attr) && !isHTMLSpace(attr[i]) {
			i++
		}
		candidate := attr[start:i]
		// If the URL ended with a comma, there are no descriptors for this
		// candidate; strip trailing commas and move to the next candidate.
		if strings.HasSuffix(candidate, ",") {
			if u := strings.TrimRight(candidate, ","); u != "" {
				urls = append(urls, u)
			}
			continue
		}
		if candidate != "" {
			urls = append(urls, candidate)
		}
		// Skip descriptors until the next comma outside parentheses.
		parenDepth := 0
		for i < len(attr) {
			switch attr[i] {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case ',':
				if parenDepth == 0 {
					i++
					goto nextCandidate
				}
			}
			i++
		}
	nextCandidate:
	}
	return urls
}

type byteEdit struct {
	start int
	stop  int
	repl  string
}

// rewriteHTMLImages replaces external HTML image tags inside goldmark-parsed
// HTMLBlock and RawHTML nodes (and any remaining HTML5 image tags outside
// protected code regions, such as `<img\fsrc="...">`) using golang.org/x/net/html.
func rewriteHTMLImages(md string) string {
	src := []byte(md)
	doc := sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	var edits []byteEdit

	collect := func(segs *text.Segments) {
		if segs == nil || segs.Len() == 0 {
			return
		}
		raw := segmentsBytes(segs, src)
		if !htmlContainsExternalImage(raw) {
			return
		}
		// Rewrite the concatenated HTML segment bytes, replacing only the
		// external image start/self-closing tags with removedImagePlaceholder.
		rewritten := rewriteExternalHTMLTags(raw)
		first := segs.At(0).Start
		last := segs.At(segs.Len() - 1).Stop
		edits = append(edits, byteEdit{start: first, stop: last, repl: rewritten})
	}

	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.HTMLBlock:
			collect(v.Lines())
		case *ast.RawHTML:
			collect(v.Segments)
		}
		return ast.WalkContinue, nil
	})
	if len(edits) > 0 {
		sort.Slice(edits, func(i, j int) bool {
			return edits[i].start < edits[j].start
		})
		var b strings.Builder
		b.Grow(len(md))
		cursor := 0
		for _, e := range edits {
			if e.start < cursor {
				continue
			}
			b.WriteString(md[cursor:e.start])
			b.WriteString(e.repl)
			cursor = e.stop
		}
		b.WriteString(md[cursor:])
		md = b.String()
	}

	// Second sweep for HTML5 image tags that CommonMark did not parse as
	// RawHTML/HTMLBlock (e.g. `<img\fsrc="...">`) outside protected code ranges.
	src = []byte(md)
	doc = sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	protected := protectedCodeRanges(src, doc)
	var b strings.Builder
	b.Grow(len(md))
	changed := false
	for i := 0; i < len(md); {
		if md[i] == '<' && !inProtectedRange(protected, i) && hasExternalTagPrefix(md[i:]) {
			z := xnethtml.NewTokenizer(strings.NewReader(md[i:]))
			tt := z.Next()
			rawLen := len(z.Raw())
			if (tt == xnethtml.StartTagToken || tt == xnethtml.SelfClosingTagToken) && rawLen > 0 && tokenHasExternalImage(z) {
				b.WriteString(removedImagePlaceholder)
				i += rawLen
				changed = true
				continue
			}
		}
		b.WriteByte(md[i])
		i++
	}
	if !changed {
		return md
	}
	return b.String()
}

// rewriteExternalHTMLTags rewrites an HTML fragment by replacing any external
// image start/self-closing tag token with removedImagePlaceholder and copying
// all other tokens byte-identical.
func rewriteExternalHTMLTags(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	z := xnethtml.NewTokenizer(bytes.NewReader(raw))
	for {
		tt := z.Next()
		if tt == xnethtml.ErrorToken {
			break
		}
		tokRaw := append([]byte(nil), z.Raw()...)
		if (tt == xnethtml.StartTagToken || tt == xnethtml.SelfClosingTagToken) && tokenHasExternalImage(z) {
			b.WriteString(removedImagePlaceholder)
		} else {
			b.Write(tokRaw)
		}
	}
	return b.String()
}

// defangExternalLinkRefDefs rewrites link reference definitions outside
// protected code regions whose destination is external, replacing the
// destination with `#`. Supports single-line and multi-line labels, next-line
// destinations, and definitions nested inside blockquotes or list items.
func defangExternalLinkRefDefs(md string) string {
	src := []byte(md)
	doc := sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	protected := protectedCodeRanges(src, doc)

	lines := strings.Split(md, "\n")
	out := append([]string(nil), lines...)
	lineOffsets := make([]int, len(lines))
	offset := 0
	for k := range lines {
		lineOffsets[k] = offset
		offset += len(lines[k]) + 1
	}

	pendingRef := false
	for i := 0; i < len(lines); {
		if pendingRef {
			pendingRef = false
			if strings.TrimSpace(lines[i]) != "" {
				if fixed, ok := defangExternalLinkRefDestLine(lines[i], protected, lineOffsets[i]); ok {
					out[i] = fixed
				}
			}
		}
		afterColon, ok := scanRefDefLabel(md, lineOffsets[i], protected)
		if !ok {
			i++
			continue
		}
		j := i
		for j+1 < len(lines) && lineOffsets[j+1] <= afterColon {
			j++
		}
		line := lines[j]
		dest := strings.TrimLeft(line[afterColon-lineOffsets[j]:], " \t")
		if dest == "" {
			pendingRef = true
		} else if raw, ok := refDefDestination(dest); ok && isExternalImageURL(unescapeMarkdown(raw)) {
			out[j] = line[:len(line)-len(dest)] + "#"
		}
		i = j + 1
	}
	return strings.Join(out, "\n")
}

// stripContainerPrefix advances past optional leading spaces/tabs and
// CommonMark container markers (blockquote `>` and list markers `- `, `* `,
// `+ `, `1. `, `1) `) so reference definitions nested inside blockquotes or
// lists are caught too.
func stripContainerPrefix(s string) int {
	i := 0
	for {
		ws := i
		for ws < len(s) && ws-i < 3 && s[ws] == ' ' {
			ws++
		}
		if ws < len(s) && s[ws] == '>' {
			i = ws + 1
			if i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			continue
		}
		if ws < len(s) && (s[ws] == '-' || s[ws] == '*' || s[ws] == '+') &&
			ws+1 < len(s) && (s[ws+1] == ' ' || s[ws+1] == '\t') {
			i = ws + 2
			continue
		}
		if ws < len(s) && s[ws] >= '0' && s[ws] <= '9' {
			d := ws
			for d < len(s) && d-ws < 9 && s[d] >= '0' && s[d] <= '9' {
				d++
			}
			if d < len(s) && (s[d] == '.' || s[d] == ')') &&
				d+1 < len(s) && (s[d+1] == ' ' || s[d+1] == '\t') {
				i = d + 2
				continue
			}
		}
		break
	}
	for k := 0; k < 3 && i < len(s) && (s[i] == ' ' || s[i] == '\t'); k++ {
		i++
	}
	return i
}

func defangExternalLinkRefDestLine(line string, protected [][2]int, lineStart int) (string, bool) {
	i := stripContainerPrefix(line)
	if i >= len(line) || line[i] == ' ' || line[i] == '\t' {
		return "", false
	}
	if inProtectedRange(protected, lineStart+i) {
		return "", false
	}
	raw, ok := refDefDestination(strings.TrimLeft(line[i:], " \t"))
	if !ok || !isExternalImageURL(unescapeMarkdown(raw)) {
		return "", false
	}
	return line[:i] + "#", true
}

func scanRefDefLabel(text string, start int, protected [][2]int) (int, bool) {
	lineEnd := strings.IndexByte(text[start:], '\n')
	var line string
	if lineEnd < 0 {
		line = text[start:]
	} else {
		line = text[start : start+lineEnd]
	}
	i := start + stripContainerPrefix(line)
	if i >= len(text) || text[i] != '[' || inProtectedRange(protected, i) {
		return 0, false
	}
	labelEnd := -1
	for j := i + 1; j < len(text); j++ {
		switch text[j] {
		case '\\':
			j++
			continue
		case '[':
			return 0, false
		case '\n':
			k := j + 1
			for k < len(text) && (text[k] == ' ' || text[k] == '\t' || text[k] == '>') {
				k++
			}
			if k >= len(text) || text[k] == '\n' {
				return 0, false
			}
			continue
		case ']':
			labelEnd = j
		}
		if labelEnd >= 0 {
			break
		}
	}
	if labelEnd <= i+1 {
		return 0, false
	}
	rest := text[labelEnd+1:]
	trimmed := strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(trimmed, ":") {
		return 0, false
	}
	return labelEnd + 1 + (len(rest) - len(trimmed)) + 1, true
}

func refDefDestination(dest string) (string, bool) {
	if strings.HasPrefix(dest, "<") {
		end := strings.IndexByte(dest, '>')
		if end < 0 {
			return "", false
		}
		return dest[1:end], true
	}
	n := 0
	for n < len(dest) && dest[n] != ' ' && dest[n] != '\t' {
		n++
	}
	return dest[:n], true
}

// rewriteInlineMarkdownImages rewrites inline `![alt](dest "title")` images
// outside goldmark-detected protected code regions.
func rewriteInlineMarkdownImages(md string) string {
	src := []byte(md)
	doc := sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	protected := protectedCodeRanges(src, doc)

	var b strings.Builder
	b.Grow(len(md))
	for i := 0; i < len(md); {
		if inProtectedRange(protected, i) {
			b.WriteByte(md[i])
			i++
			continue
		}
		if strings.HasPrefix(md[i:], "![") {
			if consumed, repl, ok := parseMarkdownImage(md[i:]); ok {
				b.WriteString(repl)
				i += consumed
				continue
			}
			b.WriteString(md[i : i+2])
			i += 2
			continue
		}
		b.WriteByte(md[i])
		i++
	}
	return b.String()
}

// parseMarkdownImage parses a `![alt](dest "title")` image at the start of s.
// When the destination URL is external it returns the consumed byte length and
// the placeholder replacement; otherwise ok is false and the caller leaves the
// original text untouched.
func parseMarkdownImage(s string) (consumed int, replacement string, ok bool) {
	j := 2
	depth := 0
	for j < len(s) {
		switch s[j] {
		case '\\':
			j += 2
			continue
		case '[':
			depth++
			j++
			continue
		case ']':
			if depth == 0 {
				goto altClosed
			}
			depth--
			j++
			continue
		default:
			j++
		}
	}
altClosed:
	if j >= len(s) || j+1 >= len(s) || s[j] != ']' || s[j+1] != '(' {
		return 0, "", false
	}
	k := skipLinkSpace(s, j+2)
	if k < len(s) && s[k] == '<' {
		k++
		for k < len(s) && s[k] != '>' {
			if s[k] == '\n' || s[k] == '\r' || s[k] == '<' {
				return 0, "", false
			}
			if s[k] == '\\' {
				k++
			}
			k++
		}
		if k >= len(s) {
			return 0, "", false
		}
		k++
	} else {
		depth = 0
		for ; k < len(s); k++ {
			switch s[k] {
			case ' ', '\t', '\n', '\r':
				goto destWS
			case '\\':
				k++
			case '(':
				depth++
			case ')':
				if depth == 0 {
					goto dest
				}
				depth--
			}
		}
		return 0, "", false
	}
destWS:
	k = skipLinkSpace(s, k)
	if k < len(s) {
		switch s[k] {
		case '"', '\'':
			q := s[k]
			k++
			for k < len(s) && s[k] != q {
				if s[k] == '\\' {
					k++
				}
				k++
			}
			if k >= len(s) {
				return 0, "", false
			}
			k++
		case '(':
			depth = 1
			for k++; k < len(s); k++ {
				switch s[k] {
				case '\\':
					k++
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						goto titleDone
					}
				}
			}
			return 0, "", false
		titleDone:
			k++
		}
		k = skipLinkSpace(s, k)
	}
	if k < len(s) && s[k] == ')' {
		goto dest
	}
	return 0, "", false
dest:
	inner := s[j+2 : k]
	dest := unescapeMarkdown(imageDestination(inner))
	if isExternalImageURL(dest) {
		return k + 1, removedImagePlaceholder, true
	}
	return 0, "", false
}

func skipLinkSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func imageDestination(inner string) string {
	dest := strings.TrimLeft(inner, " \t\r\n")
	if strings.HasPrefix(dest, "<") {
		if end := strings.IndexByte(dest, '>'); end >= 0 {
			return dest[1:end]
		}
		return strings.TrimRight(dest, ">")
	}
	if end := strings.IndexAny(dest, " \t\r\n"); end >= 0 {
		dest = dest[:end]
	}
	return strings.TrimSpace(dest)
}

// unescapeMarkdown removes CommonMark backslash escapes before ASCII
// punctuation characters (e.g. `https://evil\.com/x` -> `https://evil.com/x`).
func unescapeMarkdown(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && isASCIIPunct(s[i+1]) {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isASCIIPunct(c byte) bool {
	return (c >= '!' && c <= '/') ||
		(c >= ':' && c <= '@') ||
		(c >= '[' && c <= '`') ||
		(c >= '{' && c <= '~')
}

// neutralizeRemainingExternalImages is the fail-closed fallback invoked only
// when goldmark + x/net/html still detect an external image after the surgical
// passes. It escapes image triggers (`![` and `<img`/`<source`/`<image`/
// `<video`/`<input`) outside protected code regions so no parser differential
// can survive.
func neutralizeRemainingExternalImages(md string) string {
	src := []byte(md)
	doc := sanitizeMarkdownParser.Parser().Parse(text.NewReader(src))
	protected := protectedCodeRanges(src, doc)

	var b strings.Builder
	b.Grow(len(md) + 16)
	for i := 0; i < len(md); {
		if inProtectedRange(protected, i) {
			b.WriteByte(md[i])
			i++
			continue
		}
		if strings.HasPrefix(md[i:], "![") {
			b.WriteString(`\![`)
			i += 2
			continue
		}
		if md[i] == '<' && hasExternalTagPrefix(md[i:]) {
			b.WriteString("&lt;")
			i++
			continue
		}
		b.WriteByte(md[i])
		i++
	}
	return b.String()
}

func hasExternalTagPrefix(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{"<img", "<source", "<image", "<video", "<input"} {
		if strings.HasPrefix(lower, prefix) &&
			(len(lower) == len(prefix) || isHTMLTagNameBoundary(lower, len(prefix))) {
			return true
		}
	}
	return false
}

func isHTMLTagNameBoundary(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	switch s[i] {
	case ' ', '\t', '\n', '\r', '\f', '>', '/':
		return true
	}
	return false
}

func isHTMLSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f':
		return true
	}
	return false
}

// isExternalImageURL reports whether a Markdown/HTML image destination points
// at an absolute URL on a host outside the trusted GitHub image domains. The
// check fails closed against WHATWG URL semantics (browsers and Camo):
// scheme-only forms (`https:attacker.com/x`), backslash forms
// (`https:\attacker.com\x`, `\\attacker.com\x`), multi-slash protocol-relative
// forms (`///attacker.com/x`), and HTML character references
// (`&#104;ttps://attacker.com/x`) are all classified as external.
func isExternalImageURL(dest string) bool {
	dest = strings.TrimSpace(html.UnescapeString(dest))
	if dest == "" {
		return false
	}
	if scheme, ok := uriScheme(dest); ok && internalImageSchemes[scheme] {
		return false
	}
	norm := strings.ReplaceAll(dest, `\`, "/")
	if strings.HasPrefix(norm, "//") {
		if rest := strings.TrimLeft(norm, "/"); rest != "" {
			norm = "//" + rest
		}
	}
	u, err := url.Parse(norm)
	if err != nil {
		return true
	}
	if u.Host == "" {
		scheme, hasScheme := uriScheme(dest)
		return hasScheme && !internalImageSchemes[scheme]
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	for _, suffix := range trustedImageHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	return true
}

// internalImageSchemes are URL schemes whose destinations never trigger a
// Camo fetch and always pass through.
var internalImageSchemes = map[string]bool{
	"data":   true,
	"mailto": true,
}

func uriScheme(dest string) (string, bool) {
	for i := 0; i < len(dest); i++ {
		c := dest[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-'):
		case c == ':':
			if i == 0 {
				return "", false
			}
			return strings.ToLower(dest[:i]), true
		default:
			return "", false
		}
	}
	return "", false
}
