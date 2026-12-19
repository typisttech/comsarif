package comsarif

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

type regions map[string]region

type region struct {
	startLine   int
	endLine     int
	startColumn int
	endColumn   int
	hash        string
}

func newRegions(r io.Reader) (regions, error) {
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
		hash, ok := lineHashes[reg.startLine]
		if !ok {
			return nil, fmt.Errorf("hash composer.lock line %d for package %q", reg.startLine, pkg)
		}

		reg.hash = hash
		regs[pkg] = reg
	}

	return regs, nil
}

// lockedPackage requires only a non-empty name string. Names are compared
// verbatim and must be unique across packages and packages-dev.
type lockedPackage struct {
	Name packageName `json:"name"`
}

type packageName struct {
	value  string
	region region
}

type packageList struct {
	regs    regions
	present bool
}

func (list *packageList) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	list.present = true
	if tok.Kind() == jsontext.KindNull {
		return nil
	}
	if tok.Kind() != jsontext.KindBeginArray {
		return errors.New("expected a package array")
	}

	var pkg lockedPackage
	for dec.PeekKind() != jsontext.KindEndArray {
		pkg = lockedPackage{}
		if err = json.UnmarshalDecode(dec, &pkg); err != nil {
			return err
		}
		name := pkg.Name.value
		if name == "" {
			return errors.New("missing or empty package name")
		}
		if _, ok := list.regs[name]; ok {
			return fmt.Errorf("duplicate package %q", name)
		}
		list.regs[name] = pkg.Name.region
	}
	_, err = dec.ReadToken()
	return err
}

// parseRegions requires at least one of packages or packages-dev in
// composer.lock. Each must be an array of package objects or null,
// which counts as a present but empty list.
func parseRegions(data []byte) (regions, error) {
	var lock struct {
		Packages packageList `json:"packages"`
		Dev      packageList `json:"packages-dev"`
	}
	regs := make(regions)
	lock.Packages.regs = regs
	lock.Dev.regs = regs
	pos := lockPosition{data: data, line: 1, column: 1}
	names := json.UnmarshalFromFunc(pos.readName)
	if err := json.Unmarshal(data, &lock, json.WithUnmarshalers(names)); err != nil {
		return nil, fmt.Errorf("parse composer.lock: %w", err)
	}
	if !lock.Packages.present && !lock.Dev.present {
		return nil, errors.New("parse composer.lock: missing packages or packages-dev")
	}
	return regs, nil
}

func (p *lockPosition) readName(dec *jsontext.Decoder, name *packageName) error {
	// The decoder is just past the closing quote of "name". Its spelling
	// may use Unicode escapes, so find the opening quote in the source.
	start := bytes.LastIndexByte(p.data[:dec.InputOffset()-1], '"')
	if err := json.UnmarshalDecode(dec, &name.value); err != nil {
		return err
	}
	name.region.startLine, name.region.startColumn = p.advance(start)
	name.region.endLine, name.region.endColumn = p.advance(int(dec.InputOffset()))
	return nil
}

// lockPosition visits each byte at most once, even for single-line lock files.
type lockPosition struct {
	data   []byte
	offset int
	line   int
	column int
}

// advance converts increasing offsets to one-based UTF-16 positions.
func (p *lockPosition) advance(to int) (int, int) {
	for p.offset < to {
		r, size := utf8.DecodeRune(p.data[p.offset:])
		switch r {
		case '\r':
			p.line++
			p.column = 1
		case '\n':
			if p.offset == 0 || p.data[p.offset-1] != '\r' {
				p.line++
			}
			p.column = 1
		default:
			p.column += utf16.RuneLen(r)
		}
		p.offset += size
	}
	return p.line, p.column
}
