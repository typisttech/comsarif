package comsarif

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

// BenchmarkConvert includes both parsing and writing the complete SARIF report.
func BenchmarkConvert(b *testing.B) {
	for _, tc := range []struct {
		name                       string
		packages, findings, stride int
	}{
		{"100_packages/clean", 100, 0, 1},
		{"100_packages/one", 100, 1, 1},
		{"1000_packages/first_ten", 1000, 10, 1},
		{"1000_packages/spread_ten", 1000, 10, 111},
		{"1000_packages/all", 1000, 1000, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var audit, lock strings.Builder
			audit.WriteString(`{"advisories":{`)
			lock.WriteString(`{"packages":[`)
			for i := range tc.packages {
				if i > 0 {
					lock.WriteByte(',')
				}
				fmt.Fprintf(&lock, `
    {
        "name": "vendor/pkg%d",
        "version": "1.0.0",
        "require": {"php": "^8.2"}
    }`, i)
			}
			for i := range tc.findings {
				if i > 0 {
					audit.WriteByte(',')
				}
				fmt.Fprintf(&audit, `"vendor/pkg%[1]d":[{
					"advisoryId":"ADV-%[1]d","packageName":"vendor/pkg%[1]d",
					"title":"Example advisory","affectedVersions":"<2.0","severity":"high"
				}]`, i*tc.stride)
			}
			audit.WriteString(`},"abandoned":[]}`)
			lock.WriteString(`],"packages-dev":[]}`)

			b.ReportAllocs()
			for b.Loop() {
				report, err := NewReport(
					strings.NewReader(audit.String()), strings.NewReader(lock.String()),
					"file:///project", "composer.lock",
				)
				if err != nil {
					b.Fatal(err)
				}
				if err := report.Write(io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
