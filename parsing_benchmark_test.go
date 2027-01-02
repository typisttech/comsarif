package comsarif

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func BenchmarkParsing(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		var audit, lock strings.Builder
		audit.WriteString(`{"advisories":{`)
		lock.WriteString(`{"packages":[`)
		for i := range n {
			if i > 0 {
				audit.WriteByte(',')
				lock.WriteByte(',')
			}
			fmt.Fprintf(
				&audit,
				`"vendor/pkg%[1]d":[{"advisoryId":"ADV-%[1]d","packageName":"vendor/pkg%[1]d","affectedVersions":"<2.0","severity":"high"}]`,
				i,
			)
			fmt.Fprintf(&lock, `
    {
        "name": "vendor/pkg%d",
        "version": "1.0.0",
        "require": {"php": "^8.2"}
    }`, i)
		}
		audit.WriteString(`},"abandoned":[]}`)
		lock.WriteString(`],"packages-dev":[]}`)
		b.Run(fmt.Sprintf("audit/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := newAudit(strings.NewReader(audit.String())); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("lock/%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := newRegions(strings.NewReader(lock.String()), nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMalformedLock(b *testing.B) {
	for _, n := range []int{1, 1_000, 1_000_000} {
		b.Run(fmt.Sprintf("missing_name/%d", n), func(b *testing.B) {
			lock := `{"packages":[` + strings.Repeat("{},", n-1) + `{}],"packages-dev":[]}`
			b.ReportAllocs()
			for b.Loop() {
				if _, err := newRegions(strings.NewReader(lock), nil); err == nil {
					b.Fatal("accepted a package without a name")
				}
			}
		})
	}
}

func BenchmarkMinifiedLock(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			var lock strings.Builder
			lock.WriteString(`{"packages":[`)
			for i := range n {
				if i > 0 {
					lock.WriteByte(',')
				}
				fmt.Fprintf(
					&lock,
					`{"name":"vendor/pkg%d","version":"1.0.0","description":"日本語 😀","require":{"php":"^8.2"}}`,
					i,
				)
			}
			lock.WriteString(`],"packages-dev":[]}`)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := newRegions(strings.NewReader(lock.String()), nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
