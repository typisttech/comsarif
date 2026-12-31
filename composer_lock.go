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

func newRegions(r io.Reader) (regions, error) {
	// TODO: Find a way to read it in chunks instead of io.ReadAll
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read composer.lock JSON: %v", err)
	}

	regs, err := parseRegions(data)
	if err != nil {
		return nil, err
	}

	lineHashes := primaryLocationLineHashesByLine(data)
	for pkg, reg := range regs {
		hash, ok := lineHashes[reg.line]
		if !ok {
			return nil, fmt.Errorf("hash composer.lock line %d for package %q", reg.line, pkg)
		}

		reg.hash = hash
		regs[pkg] = reg
	}

	return regs, nil
}

// lineBreakOffsets records the last byte of each LF, CRLF or lone CR.
func lineBreakOffsets(data []byte) []int {
	offsets := make([]int, 0, bytes.Count(data, []byte("\n")))
	for i, b := range data {
		if b == '\n' || (b == '\r' && (i+1 == len(data) || data[i+1] != '\n')) {
			offsets = append(offsets, i)
		}
	}
	return offsets
}

func parseRegions(data []byte) (regions, error) {
	lines := newLineRegions(data)
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	if err := expectDelim(decoder, '{'); err != nil {
		return nil, fmt.Errorf("parse composer.lock: %v", err)
	}

	regs := make(regions)
	seen := make(map[string]bool, 2)
	for decoder.PeekKind() != jsontext.KindEndObject {
		field, err := nextJSONString(decoder)
		if err != nil {
			return nil, fmt.Errorf("parse composer.lock: parse top level object key: %v", err)
		}

		switch field {
		case "packages", "packages-dev":
			if err = parsePackageArray(decoder, field, &lines, regs); err != nil {
				return nil, fmt.Errorf("parse composer.lock: %w", err)
			}
			seen[field] = true
		default:
			if err = decoder.SkipValue(); err != nil {
				return nil, fmt.Errorf("parse composer.lock field %q: %w", field, err)
			}
		}
	}

	if err := expectDelim(decoder, '}'); err != nil {
		return nil, fmt.Errorf("parse composer.lock: %v", err)
	}

	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse composer.lock: trailing data")
	}

	for _, field := range []string{"packages", "packages-dev"} {
		if !seen[field] {
			return nil, fmt.Errorf("parse composer.lock: missing %q array", field)
		}
	}

	return regs, nil
}

func parsePackageArray(decoder *jsontext.Decoder, field string, lines *lineRegions, regions regions) error {
	if err := expectDelim(decoder, '['); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}

	for i := 0; decoder.PeekKind() != jsontext.KindEndArray; i++ {
		if err := expectDelim(decoder, '{'); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}

		pkg, reg, err := locatePackageRegion(decoder, lines)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}

		identity := packageIdentity(pkg)
		if _, ok := regions[identity]; ok {
			return fmt.Errorf("%s[%d]: duplicate package %q", field, i, pkg)
		}
		regions[identity] = reg

		if err := expectDelim(decoder, '}'); err != nil {
			return fmt.Errorf("%s[%d] package %q: %w", field, i, pkg, err)
		}
	}

	return expectDelim(decoder, ']')
}

func locatePackageRegion(decoder *jsontext.Decoder, lines *lineRegions) (string, region, error) {
	var name string
	var offset int64

	for decoder.PeekKind() != jsontext.KindEndObject {
		field, err := nextJSONString(decoder)
		if err != nil {
			return "", region{}, fmt.Errorf("parse package field: %v", err)
		}

		if field != "name" {
			if err = decoder.SkipValue(); err != nil {
				return "", region{}, fmt.Errorf("parse package field %q: %w", field, err)
			}
			continue
		}

		offset = decoder.InputOffset()
		val, err := nextJSONString(decoder)
		if err != nil {
			return "", region{}, fmt.Errorf("parse package name value: %v", err)
		}
		if err := validatePackageName(val); err != nil {
			return "", region{}, fmt.Errorf("name %q: %w", val, err)
		}
		name = val
	}

	if name == "" {
		return "", region{}, errors.New("package object missing name")
	}

	reg, err := lines.regionAt(int(offset))
	return name, reg, err
}

type lineRegions struct {
	data   []byte
	breaks []int
	last   region
}

func newLineRegions(data []byte) lineRegions {
	return lineRegions{data: data, breaks: lineBreakOffsets(data)}
}

func (l *lineRegions) regionAt(offset int) (region, error) {
	line := sort.SearchInts(l.breaks, offset) + 1
	// Package offsets are read in file order, so only the latest line can repeat.
	if line == l.last.line {
		return l.last, nil
	}

	start := 0
	if line > 1 {
		start = l.breaks[line-2] + 1
	}
	end := len(l.data)
	if line-1 < len(l.breaks) {
		end = l.breaks[line-1]
	}

	lineData := l.data[start:end]
	before, _, ok := bytes.Cut(lineData, []byte{'"'})
	if !ok {
		return region{}, errors.New("package name line missing quotes")
	}
	lastQuote := bytes.LastIndexByte(lineData, '"')

	l.last = region{
		line:        line,
		startColumn: utf16Column(before),
		endColumn:   utf16Column(lineData[:lastQuote+1]),
	}
	return l.last, nil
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
