package comsarif

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	lineHashBlockSize = 100
	lineHashMod       = uint64(37)
	lineHashEOF       = uint64(65535)
)

type lineHash struct {
	value uint64
	count int
}

func (h lineHash) String() string {
	var buf [40]byte
	b := strconv.AppendUint(buf[:0], h.value, 16)
	b = append(b, ':')
	return string(strconv.AppendInt(b, int64(h.count), 10))
}

// primaryLocationLineHashes computes hashes with
// github/codeql-action/upload-sarif action's [algorithm].
//
// [algorithm]: https://github.com/github/codeql-action/blob/048d0ea295b6784a80010b29fd3af3ee29461dcd/src/fingerprints.ts
func primaryLocationLineHashes(data []byte, breaks []int, last int) []lineHash {
	h := hasher{
		hashes:   make([]lineHash, 0, last),
		counts:   make(map[uint64]int, last),
		firstMod: 1,
	}
	for range lineHashBlockSize {
		h.firstMod *= lineHashMod
	}
	start := 0
	for _, end := range breaks {
		h.writeLine(data[start:end], '\n')
		if len(h.hashes) >= last {
			return h.hashes
		}
		start = end + 1
	}
	h.writeLine(data[start:], lineHashEOF)
	for range lineHashBlockSize {
		h.write(0)
	}
	return h.hashes
}

type hasher struct {
	window [lineHashBlockSize]struct {
		prefix uint64
		start  bool
	}
	hashes   []lineHash
	counts   map[uint64]int
	firstMod uint64
	prefix   uint64
	index    int
}

func (h *hasher) writeLine(data []byte, end uint64) {
	start := h.index
	h.window[start].prefix = h.prefix
	h.window[start].start = true
	for len(data) > 0 {
		c := data[0]
		switch {
		case c == ' ' || c == '\t' || c == '\r': // CR in CRLF
			data = data[1:]
			continue
		case c < utf8.RuneSelf:
			h.write(uint64(c))
			data = data[1:]
		default:
			r, size := utf8.DecodeRune(data)
			var units [2]uint16
			for _, unit := range utf16.AppendRune(units[:0], r) {
				h.write(uint64(unit))
			}
			data = data[size:]
		}
		// Once this line's window closes, its tail cannot affect any hash.
		if !h.window[start].start {
			return
		}
	}
	h.write(end)
}

func (h *hasher) write(unit uint64) {
	h.prefix = lineHashMod*h.prefix + unit
	h.index = (h.index + 1) % lineHashBlockSize
	slot := &h.window[h.index]
	if slot.start {
		// Subtract the prefix before this line, shifted by 100 UTF-16
		// units. Count every occurrence, even on lines without packages.
		value := h.prefix - h.firstMod*slot.prefix
		h.counts[value]++
		h.hashes = append(h.hashes, lineHash{value: value, count: h.counts[value]})
		slot.start = false
	}
}
