package comsarif

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"sort"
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

	regs, err := parseRegions(data, lineBreakOffsets(data))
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

func parseRegions(data []byte, lineBreaks []int) (regions, error) {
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
			if err = parsePackageArray(decoder, field, data, lineBreaks, regs); err != nil {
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

func parsePackageArray(decoder *jsontext.Decoder, field string, data []byte, newlines []int, regions regions) error {
	if err := expectDelim(decoder, '['); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}

	for i := 0; decoder.PeekKind() != jsontext.KindEndArray; i++ {
		if err := expectDelim(decoder, '{'); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}

		pkg, reg, err := locatePackageRegion(decoder, data, newlines)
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

func locatePackageRegion(decoder *jsontext.Decoder, data []byte, newlines []int) (string, region, error) {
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

	line := sort.SearchInts(newlines, int(offset)) + 1

	start := 0
	if line > 1 {
		start = newlines[line-2] + 1
	}
	end := len(data)
	if line-1 < len(newlines) {
		end = newlines[line-1]
	}

	lineData := data[start:end]
	startColumn := bytes.IndexByte(lineData, '"') + 1
	endColumn := bytes.LastIndexByte(lineData, '"') + 2

	r := region{
		line:        line,
		startColumn: startColumn,
		endColumn:   endColumn,
	}

	return name, r, nil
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
