package comsarif

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"sort"
	"unicode/utf16"
	"unicode/utf8"
)

type regions map[string]region

type region struct {
	line        int
	startColumn int
	endColumn   int
	hash        string
}

type packageOffset struct {
	name   string
	offset int
}

type packageIndex struct {
	seen       map[string]bool
	wanted     map[string]bool
	entries    []packageOffset
	source     bytes.Buffer
	extraLines int
}

// Write keeps the original text through the last requested name and its
// fingerprint window. Each LF contributes a UTF-16 unit, so 100 further
// LFs suffice even if every intervening line is blank. The decoder still
// reads and validates the rest of the file.
func (index *packageIndex) Write(p []byte) (int, error) {
	if index.wanted != nil && len(index.entries) == len(index.wanted) {
		if len(index.entries) == 0 || index.extraLines >= lineHashBlockSize {
			return len(p), nil
		}
		index.extraLines += bytes.Count(p, []byte("\n"))
	}
	n, _ := index.source.Write(p) // bytes.Buffer.Write always succeeds.
	return n, nil
}

// newRegions validates every package, but only locates packages with
// findings. A nil selection requests all regions.
func newRegions(r io.Reader, wanted map[string]bool) (regions, error) {
	index := &packageIndex{seen: make(map[string]bool), wanted: wanted}
	input := &inputReader{src: r}
	err := parsePackages(jsontext.NewDecoder(io.TeeReader(input, index)), index)
	if input.err != nil && input.err != io.EOF { //nolint:errorlint // Only an unwrapped EOF denotes a clean read.
		return nil, fmt.Errorf("read composer.lock JSON: %v", input.err)
	}
	if err != nil {
		return nil, err
	}

	return index.regions(), nil
}

func (index *packageIndex) regions() regions {
	regs := make(regions, len(index.entries))
	if len(index.entries) == 0 {
		return regs
	}

	data := index.source.Bytes()
	breaks := lineBreakOffsets(data)
	last := sort.SearchInts(breaks, index.entries[len(index.entries)-1].offset) + 1
	hashes := primaryLocationLineHashes(data, breaks, last)
	var reg region
	line := 1
	for _, entry := range index.entries {
		// Offsets are in file order. All packages on a line share a region.
		for line <= len(breaks) && breaks[line-1] < entry.offset {
			line++
		}
		if line != reg.line {
			reg = regionAt(data, breaks, line)
			reg.hash = hashes[line-1].String()
		}
		regs[entry.name] = reg
	}
	return regs
}

// lineBreakOffsets records the last byte of each LF, CRLF or lone CR.
func lineBreakOffsets(data []byte) []int {
	n := bytes.Count(data, []byte("\n"))
	if n == 0 && !bytes.ContainsRune(data, '\r') {
		return nil
	}
	offsets := make([]int, 0, n)
	for i, b := range data {
		if b == '\n' || (b == '\r' && (i+1 == len(data) || data[i+1] != '\n')) {
			offsets = append(offsets, i)
		}
	}
	return offsets
}

func parsePackages(decoder *jsontext.Decoder, index *packageIndex) error {
	if err := expectDelim(decoder, '{'); err != nil {
		return fmt.Errorf("parse composer.lock: %v", err)
	}

	seen := make(map[string]bool, 2)
	for decoder.PeekKind() != jsontext.KindEndObject {
		field, err := nextJSONString(decoder)
		if err != nil {
			return fmt.Errorf("parse composer.lock: parse top level object key: %v", err)
		}

		switch field {
		case "packages", "packages-dev":
			if err = parsePackageArray(decoder, field, index); err != nil {
				return fmt.Errorf("parse composer.lock: %w", err)
			}
			seen[field] = true
		default:
			if err = decoder.SkipValue(); err != nil {
				return fmt.Errorf("parse composer.lock field %q: %w", field, err)
			}
		}
	}

	if err := expectDelim(decoder, '}'); err != nil {
		return fmt.Errorf("parse composer.lock: %v", err)
	}

	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return errors.New("parse composer.lock: trailing data")
	}

	for _, field := range []string{"packages", "packages-dev"} {
		if !seen[field] {
			return fmt.Errorf("parse composer.lock: missing %q array", field)
		}
	}

	return nil
}

func parsePackageArray(decoder *jsontext.Decoder, field string, index *packageIndex) error {
	if err := expectDelim(decoder, '['); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}

	for i := 0; decoder.PeekKind() != jsontext.KindEndArray; i++ {
		if err := expectDelim(decoder, '{'); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}

		pkg, offset, err := locatePackageName(decoder)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}

		identity := packageIdentity(pkg)
		if index.seen[identity] {
			return fmt.Errorf("%s[%d]: duplicate package %q", field, i, pkg)
		}
		index.seen[identity] = true
		if index.wanted == nil || index.wanted[identity] {
			index.entries = append(index.entries, packageOffset{name: identity, offset: offset})
		}

		if err := expectDelim(decoder, '}'); err != nil {
			return fmt.Errorf("%s[%d] package %q: %w", field, i, pkg, err)
		}
	}

	return expectDelim(decoder, ']')
}

func locatePackageName(decoder *jsontext.Decoder) (string, int, error) {
	var name string
	var offset int64

	for decoder.PeekKind() != jsontext.KindEndObject {
		field, err := decoder.ReadToken()
		if err != nil {
			return "", 0, fmt.Errorf("parse package field: %v", err)
		}

		if field.String() != "name" {
			if err = decoder.SkipValue(); err != nil {
				return "", 0, fmt.Errorf("parse package field %q: %w", decoder.StackPointer(), err)
			}
			continue
		}

		offset = decoder.InputOffset()
		val, err := nextJSONString(decoder)
		if err != nil {
			return "", 0, fmt.Errorf("parse package name value: %v", err)
		}
		if err := validatePackageName(val); err != nil {
			return "", 0, fmt.Errorf("name %q: %w", val, err)
		}
		name = val
	}

	if name == "" {
		return "", 0, errors.New("package object missing name")
	}

	return name, int(offset), nil
}

// The decoder has already read a quoted name key on this line.
func regionAt(data []byte, breaks []int, line int) region {
	start := 0
	if line > 1 {
		start = breaks[line-2] + 1
	}
	end := len(data)
	if line <= len(breaks) {
		end = breaks[line-1]
	}
	lineData := data[start:end]
	firstQuote := bytes.IndexByte(lineData, '"')
	lastQuote := bytes.LastIndexByte(lineData, '"')
	return region{
		line:        line,
		startColumn: utf16Column(lineData[:firstQuote]),
		endColumn:   utf16Column(lineData[:lastQuote+1]),
	}
}

// utf16Column returns the one-based column after the given source prefix.
func utf16Column(prefix []byte) int {
	column := 1
	for len(prefix) > 0 {
		if prefix[0] < utf8.RuneSelf {
			column++
			prefix = prefix[1:]
			continue
		}
		r, size := utf8.DecodeRune(prefix)
		column += utf16.RuneLen(r)
		prefix = prefix[size:]
	}
	return column
}

func expectDelim(decoder *jsontext.Decoder, want jsontext.Kind) error {
	tok, err := decoder.ReadToken()
	if err != nil {
		return err
	}

	if tok.Kind() != want {
		return fmt.Errorf("expected %q, got %v", want, tok)
	}

	return nil
}

func nextJSONString(decoder *jsontext.Decoder) (string, error) {
	tok, err := decoder.ReadToken()
	if err != nil {
		return "", err
	}

	if tok.Kind() != jsontext.KindString {
		return "", fmt.Errorf("expected JSON string literals, got %v", tok)
	}

	return tok.String(), nil
}
