package comsarif

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/google/go-cmp/cmp"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
)

func TestTruncate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		s      string
		maxLen int
		want   string
	}{
		{"empty_string", "", 10, ""},
		{"shorter_than_maxLen", "hello", 10, "hello"},
		{"exactly_maxLen", "hello", 5, "hello"},
		{"longer_than_maxLen", "hello world", 5, "hello"},
		{"maxLen_0", "hello", 0, ""},
		{"maxLen_1", "hello", 1, "h"},
		{"multi_byte_utf8_by_rune_count", "héllo", 3, "hél"},
		{"emoji_single", "😀hello", 1, "😀"},
		{"emoji_truncated", "😀😁😂", 2, "😀😁"},
		{"chinese_characters", "你好世界", 2, "你好"},
		{"mixed_ascii_and_chinese", "ab你cd", 3, "ab你"},
		{"very_large_maxLen", "hi", 1000, "hi"},
		{"all_spaces", "   ", 2, "  "},
		{"newlines", "a\nb\nc", 3, "a\nb"},
		{"unicode_accents", "café", 3, "caf"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := truncate(tt.s, tt.maxLen)
			if got != tt.want {
				t.Errorf("truncate(%q, %d) = %q, want %q", tt.s, tt.maxLen, got, tt.want)
			}
		})
	}
}

func TestNewRegions_Hashes(t *testing.T) {
	t.Parallel()

	composerLock := `{
	  "packages": [
	    {"name": "vendor/pkg"},
	    {"name": "vendor/pkg-two"}
	  ],
	  "packages-dev": [
	    {"name": "vendor/dev"}
	  ]
	}`

	regs, err := newRegions(strings.NewReader(composerLock), nil)
	if err != nil {
		t.Fatalf("newRegions() unexpected error: %v", err)
	}

	data := []byte(composerLock)
	breaks := lineBreakOffsets(data)
	lineHashes := primaryLocationLineHashes(data, breaks, len(breaks)+1)
	for pkg, reg := range regs {
		if got, want := reg.hash, lineHashes[reg.line-1].String(); got != want {
			t.Errorf("newRegions() fingerprint for %q = %q, want %q", pkg, got, want)
		}
	}
}

func TestNewLocation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		reg             region
		wantStartLine   *int
		wantStartColumn *int
		wantEndColumn   *int
	}{
		{"basic_region", region{line: 10, startColumn: 5, endColumn: 20, hash: "dummy"}, new(10), new(5), new(20)},
		{"line_1", region{line: 1, startColumn: 1, endColumn: 10, hash: "dummy"}, new(1), new(1), new(10)},
		{"zero_values", region{line: 0, startColumn: 0, endColumn: 0, hash: "dummy"}, new(0), new(0), new(0)},
		{
			"large_line_number",
			region{line: 9999, startColumn: 3, endColumn: 50, hash: "dummy"},
			new(9999),
			new(3),
			new(50),
		},
		{
			"start_equals_end_column",
			region{line: 5, startColumn: 7, endColumn: 7, hash: "dummy"},
			new(5),
			new(7),
			new(7),
		},
		{
			"end_column_less_than_start",
			region{line: 2, startColumn: 15, endColumn: 3, hash: "dummy"},
			new(2),
			new(15),
			new(3),
		},
		{"single_char_region", region{line: 3, startColumn: 1, endColumn: 2, hash: "dummy"}, new(3), new(1), new(2)},
		{"line_100", region{line: 100, startColumn: 10, endColumn: 40, hash: "dummy"}, new(100), new(10), new(40)},
		{
			"wide_column_range",
			region{line: 50, startColumn: 1, endColumn: 1000, hash: "dummy"},
			new(50),
			new(1),
			new(1000),
		},
		{"all_ones", region{line: 1, startColumn: 1, endColumn: 1, hash: "dummy"}, new(1), new(1), new(1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			aLoc := sarif.NewSimpleArtifactLocation("composer.lock")

			loc := newLocation(tt.reg, aLoc)
			if loc == nil {
				t.Fatal("newLocation() returned nil")
			}

			pl := loc.PhysicalLocation
			if pl == nil {
				t.Fatal("newLocation() PhysicalLocation is nil")
			}

			r := pl.Region
			if r == nil {
				t.Fatal("newLocation() Region is nil")
			}
			if diff := cmp.Diff(tt.wantStartLine, r.StartLine); diff != "" {
				t.Errorf("newLocation() StartLine mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantStartColumn, r.StartColumn); diff != "" {
				t.Errorf("newLocation() StartColumn mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantEndColumn, r.EndColumn); diff != "" {
				t.Errorf("newLocation() EndColumn mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAdvisoryFindings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		advisories  []advisory
		wantRules   int
		wantResults int
		wantErr     bool
	}{
		{"no_advisories", nil, 0, 0, false},
		{
			"single_advisory",
			[]advisory{{
				id: "ADV-001", packageName: "vendor/pkg",
				affectedVersions: ">=1.0", cve: "CVE-2023-1234",
			}},
			1, 1, false,
		},
		{
			"two_advisories_same_package",
			[]advisory{
				{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
				{id: "ADV-002", packageName: "vendor/pkg", affectedVersions: "<2.0"},
			},
			2, 2, false,
		},
		{
			"two_advisories_different_packages",
			[]advisory{
				{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
				{id: "ADV-002", packageName: "a/b", affectedVersions: "<2.0"},
			},
			2, 2, false,
		},
		{
			"three_advisories",
			[]advisory{
				{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
				{id: "ADV-002", packageName: "a/b", affectedVersions: "<2.0"},
				{id: "ADV-003", packageName: "c/d", affectedVersions: "<3.0"},
			},
			3, 3, false,
		},
		{
			"package_not_in_regions",
			[]advisory{{
				id: "ADV-001", packageName: "unknown/pkg", affectedVersions: ">=1.0",
			}},
			0, 0, true,
		},
		{
			"advisory_with_severity",
			[]advisory{{
				id: "ADV-001", packageName: "vendor/pkg",
				affectedVersions: ">=1.0", severity: severityCritical,
			}},
			1, 1, false,
		},
		{
			"advisory_with_no_cve_uses_id",
			[]advisory{{
				id: "ADV-001", packageName: "vendor/pkg",
				affectedVersions: ">=1.0",
			}},
			1, 1, false,
		},
		{
			"long_description_truncated",
			[]advisory{{
				id: "ADV-001", packageName: "vendor/pkg",
				affectedVersions: ">=1.0",
				cve:              strings.Repeat("X", 2000),
			}},
			1, 1, false,
		},
		{
			"advisory_with_low_severity",
			[]advisory{{
				id: "ADV-001", packageName: "vendor/pkg",
				affectedVersions: ">=1.0", severity: severityLow,
			}},
			1, 1, false,
		},
		{
			"four_advisories_different_packages",
			[]advisory{
				{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
				{id: "ADV-002", packageName: "a/b", affectedVersions: "<2.0"},
				{id: "ADV-003", packageName: "c/d", affectedVersions: "<3.0"},
				{id: "ADV-004", packageName: "vendor/pkg", affectedVersions: "~1.5"},
			},
			4, 4, false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			aLoc := sarif.NewSimpleArtifactLocation("composer.lock")
			regs := regions{
				"vendor/pkg": {line: 5, startColumn: 1, endColumn: 20, hash: "hash-5:1"},
				"a/b":        {line: 10, startColumn: 2, endColumn: 15, hash: "hash-10:1"},
				"c/d":        {line: 20, startColumn: 3, endColumn: 25, hash: "hash-20:1"},
			}

			rules, results, err := advisoryFindings(regs, aLoc, tt.advisories...)
			if tt.wantErr {
				if err == nil {
					t.Error("advisoryFindings() unexpected success")
				}
				return
			}
			if err != nil {
				t.Fatalf("advisoryFindings() unexpected error: %v", err)
			}
			if len(rules) != tt.wantRules {
				t.Errorf("advisoryFindings() rules len = %d, want %d", len(rules), tt.wantRules)
			}
			if len(results) != tt.wantResults {
				t.Errorf("advisoryFindings() results len = %d, want %d", len(results), tt.wantResults)
			}
		})
	}
}

func TestAdvisoryFindings_RuleAndResultContent(t *testing.T) {
	t.Parallel()

	aLoc := sarif.NewSimpleArtifactLocation("composer.lock")
	regs := regions{
		"vendor/pkg": {line: 5, startColumn: 1, endColumn: 20, hash: "linehash:1"},
	}

	adv := advisory{
		id:               "ADV-001",
		packageName:      "vendor/pkg",
		affectedVersions: ">=1.0",
		cve:              "CVE-2023-1234",
		severity:         severityHigh,
	}

	rules, results, err := advisoryFindings(regs, aLoc, adv)
	if err != nil {
		t.Fatalf("advisoryFindings() unexpected error: %v", err)
	}
	if len(rules) != 1 {
		t.Errorf("advisoryFindings() rules len = %d, want 1", len(rules))
	}
	if len(results) != 1 {
		t.Errorf("advisoryFindings() results len = %d, want 1", len(results))
	}

	wantRuleID := adv.ruleID()
	if rules[0].ID == nil || *rules[0].ID != wantRuleID {
		t.Errorf("advisoryFindings() rule ID = %v, want %q", rules[0].ID, wantRuleID)
	}

	if results[0].RuleID == nil || *results[0].RuleID != wantRuleID {
		t.Errorf("advisoryFindings() result RuleID = %v, want %q", results[0].RuleID, wantRuleID)
	}

	if results[0].Message.Text == nil || !strings.Contains(*results[0].Message.Text, "vendor/pkg") {
		t.Errorf("advisoryFindings() result message missing vendor/pkg: %v", results[0].Message.Text)
	}

	fp := results[0].PartialFingerprints
	if got := fp["primaryLocationLineHash"]; got != "linehash:1" {
		t.Errorf("advisoryFindings() result fingerprint = %q, want %q", got, "linehash:1")
	}
}

func TestAbandonedFindings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		abandonments []abandonment
		wantResults  int
		wantErr      bool
	}{
		{"no_abandonments", nil, 0, false},
		{
			"single_abandonment_with_replacement",
			[]abandonment{{packageName: "vendor/old", replacement: "vendor/new"}},
			1,
			false,
		},
		{"single_abandonment_no_replacement", []abandonment{{packageName: "vendor/old", replacement: ""}}, 1, false},
		{
			"two_abandonments",
			[]abandonment{
				{packageName: "vendor/old", replacement: "vendor/new"},
				{packageName: "another/pkg", replacement: ""},
			},
			2, false,
		},
		{
			"three_abandonments",
			[]abandonment{
				{packageName: "vendor/old", replacement: ""},
				{packageName: "another/pkg", replacement: ""},
				{packageName: "third/pkg", replacement: "new/pkg"},
			},
			3, false,
		},
		{"package_not_in_regions", []abandonment{{packageName: "unknown/pkg", replacement: ""}}, 0, true},
		{
			"second_package_not_in_regions",
			[]abandonment{
				{packageName: "vendor/old", replacement: ""},
				{packageName: "unknown/pkg", replacement: ""},
			},
			0, true,
		},
		{
			"abandonment_with_long_replacement",
			[]abandonment{{packageName: "vendor/old", replacement: strings.Repeat("r", 200)}},
			1,
			false,
		},
		{
			"two_replacements_provided",
			[]abandonment{
				{packageName: "vendor/old", replacement: "new/one"},
				{packageName: "another/pkg", replacement: "new/two"},
			},
			2, false,
		},
		{
			"three_abandonments_all_with_replacements",
			[]abandonment{
				{packageName: "vendor/old", replacement: "new/a"},
				{packageName: "another/pkg", replacement: "new/b"},
				{packageName: "third/pkg", replacement: "new/c"},
			},
			3, false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			aLoc := sarif.NewSimpleArtifactLocation("composer.lock")
			regs := regions{
				"vendor/old":  {line: 5, startColumn: 1, endColumn: 20, hash: "hash-5:1"},
				"another/pkg": {line: 10, startColumn: 2, endColumn: 15, hash: "hash-10:1"},
				"third/pkg":   {line: 20, startColumn: 3, endColumn: 25, hash: "hash-20:1"},
			}

			rule, results, err := abandonedFindings(regs, aLoc, tt.abandonments)
			if tt.wantErr {
				if err == nil {
					t.Error("abandonedFindings() unexpected success")
				}
				return
			}
			if err != nil {
				t.Fatalf("abandonedFindings() unexpected error: %v", err)
			}
			if rule == nil {
				t.Fatal("abandonedFindings() rule is nil")
			}
			if rule.ID == nil || *rule.ID != "abandoned" {
				t.Errorf("abandonedFindings() rule ID = %v, want %q", rule.ID, "abandoned")
			}
			if len(results) != tt.wantResults {
				t.Errorf("abandonedFindings() results len = %d, want %d", len(results), tt.wantResults)
			}
		})
	}
}

func TestAbandonedFindings_ResultContent(t *testing.T) {
	t.Parallel()

	aLoc := sarif.NewSimpleArtifactLocation("composer.lock")
	regs := regions{
		"vendor/old": {line: 5, startColumn: 1, endColumn: 20, hash: "linehash:1"},
	}

	ab := abandonment{packageName: "vendor/old", replacement: "vendor/new"}
	rule, results, err := abandonedFindings(regs, aLoc, []abandonment{ab})
	if err != nil {
		t.Fatalf("abandonedFindings() unexpected error: %v", err)
	}

	if rule.ID == nil || *rule.ID != "abandoned" {
		t.Errorf("abandonedFindings() rule ID = %v, want abandoned", rule.ID)
	}
	if rule.ShortDescription == nil || rule.ShortDescription.Text == nil || *rule.ShortDescription.Text == "" {
		t.Error("abandonedFindings() rule ShortDescription not set")
	}

	if len(results) != 1 {
		t.Fatalf("abandonedFindings() results len = %d , want 1", len(results))
	}
	res := results[0]
	if res.RuleID == nil || *res.RuleID != "abandoned" {
		t.Errorf("abandonedFindings() result RuleID = %v, want abandoned", res.RuleID)
	}
	if res.Message.Text == nil || !strings.Contains(*res.Message.Text, "vendor/old") {
		t.Errorf("abandonedFindings() result message missing vendor/old: %v", res.Message.Text)
	}
	if got := res.PartialFingerprints["primaryLocationLineHash"]; got != "linehash:1" {
		t.Errorf("abandonedFindings() result fingerprint = %q, want %q", got, "linehash:1")
	}
}

func TestBuild(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		aud         audit
		wantRules   int
		wantResults int
		wantErr     bool
	}{
		{"empty_audit", audit{}, 0, 0, false},
		{
			"one_advisory_no_abandonments",
			audit{
				advisories: []advisory{{
					id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0",
				}},
			},
			1, 1, false,
		},
		{
			"no_advisories_one_abandonment",
			audit{
				abandonments: []abandonment{{packageName: "vendor/old", replacement: ""}},
			},
			1, 1, false,
		},
		{
			"one_advisory_one_abandonment",
			audit{
				advisories: []advisory{{
					id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0",
				}},
				abandonments: []abandonment{{packageName: "vendor/old", replacement: ""}},
			},
			2, 2, false,
		},
		{
			"two_advisories_two_abandonments",
			audit{
				advisories: []advisory{
					{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
					{id: "ADV-002", packageName: "a/b", affectedVersions: "<2.0"},
				},
				abandonments: []abandonment{
					{packageName: "vendor/old", replacement: ""},
					{packageName: "a/b", replacement: "new/pkg"},
				},
			},
			3, 4, false,
		},
		{
			"advisory_package_not_in_regions",
			audit{
				advisories: []advisory{{
					id: "ADV-001", packageName: "unknown/pkg", affectedVersions: ">=1.0",
				}},
			},
			0, 0, true,
		},
		{
			"abandoned_package_not_in_regions",
			audit{
				abandonments: []abandonment{{packageName: "unknown/pkg", replacement: ""}},
			},
			0, 0, true,
		},
		{
			"two_advisories_no_abandonments",
			audit{
				advisories: []advisory{
					{id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0"},
					{id: "ADV-002", packageName: "a/b", affectedVersions: "<2.0"},
				},
			},
			2, 2, false,
		},
		{
			"advisory_with_severity_high",
			audit{
				advisories: []advisory{{
					id: "ADV-001", packageName: "vendor/pkg",
					affectedVersions: ">=1.0", severity: severityHigh,
				}},
			},
			1, 1, false,
		},
		{
			"one_advisory_one_abandonment_same_package",
			audit{
				advisories: []advisory{{
					id: "ADV-001", packageName: "vendor/pkg", affectedVersions: ">=1.0",
				}},
				abandonments: []abandonment{{packageName: "vendor/pkg", replacement: ""}},
			},
			2, 2, false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			aLoc := sarif.NewSimpleArtifactLocation("composer.lock")
			regs := regions{
				"vendor/pkg": {line: 5, startColumn: 1, endColumn: 20, hash: "hash-5:1"},
				"a/b":        {line: 10, startColumn: 2, endColumn: 15, hash: "hash-10:1"},
				"vendor/old": {line: 15, startColumn: 3, endColumn: 25, hash: "hash-15:1"},
			}

			rules, results, err := build(tt.aud, regs, aLoc)
			if tt.wantErr {
				if err == nil {
					t.Error("build() unexpected success")
				}
				return
			}
			if err != nil {
				t.Fatalf("build() unexpected error: %v", err)
			}
			if len(rules) != tt.wantRules {
				t.Errorf("build() rules len = %d, want %d", len(rules), tt.wantRules)
			}
			if len(results) != tt.wantResults {
				t.Errorf("build() results len = %d, want %d", len(results), tt.wantResults)
			}
		})
	}
}

func TestNewReport(t *testing.T) {
	t.Parallel()

	validComposerLock := `{"packages":[{"name":"VENDOR/PKG"}],"packages-dev":[]}`
	validAuditEmpty := `{"advisories":[],"abandoned":[]}`
	validAuditWithAdvisory := `{
		"advisories":{
			"vendor/pkg":[{
				"advisoryId":"ADV-001",
				"packageName":"vendor/pkg",
				"affectedVersions":">=1.0",
				"title":"Test Advisory"
			}]
		},
		"abandoned":[]
	}`
	validAuditWithAbandonment := `{
		"advisories":[],
		"abandoned":{"vendor/pkg":null}
	}`
	validAuditBoth := `{
		"advisories":{
			"VENDOR/pkg":[{
				"advisoryId":"ADV-001",
				"packageName":"Vendor/Pkg",
				"affectedVersions":">=1.0",
				"title":"Test"
			}]
		},
		"abandoned":{"vendor/PKG":null}
	}`

	tests := []struct {
		name             string
		auditJSON        string
		composerLockJSON string
		rootURI          string
		lockURI          string
		wantErr          bool
	}{
		{"empty_audit_and_lock", validAuditEmpty, validComposerLock, "/path/to/root", "composer.lock", false},
		{"audit_with_advisory", validAuditWithAdvisory, validComposerLock, "/path/to/root", "composer.lock", false},
		{
			"audit_with_abandonment",
			validAuditWithAbandonment,
			validComposerLock,
			"/path/to/root",
			"composer.lock",
			false,
		},
		{
			"audit_with_both_advisory_and_abandonment",
			validAuditBoth,
			validComposerLock,
			"/path/to/root",
			"composer.lock",
			false,
		},
		{"empty_rootURI_and_lockURI", validAuditEmpty, validComposerLock, "", "", false},
		{"invalid_root_uri", validAuditEmpty, validComposerLock, "%zz", "composer.lock", true},
		{"invalid_unused_lock_uri", validAuditEmpty, validComposerLock, "/root", "%zz", false},
		{"invalid_lock_uri", validAuditWithAdvisory, validComposerLock, "/root", "%zz", true},
		{"backslash_in_uri", validAuditWithAbandonment, validComposerLock, "/root", `sub\composer.lock`, true},
		{"invalid_audit_JSON", `not json`, validComposerLock, "", "", true},
		{"invalid_composer_lock_JSON", validAuditEmpty, `not json`, "", "", true},
		{
			"advisory_references_package_not_in_composer_lock",
			`{"advisories":{"missing/pkg":[{"advisoryId":"ADV-001","packageName":"missing/pkg","affectedVersions":">=1.0"}]},"abandoned":[]}`,
			validComposerLock,
			"",
			"",
			true,
		},
		{
			"abandonment_references_package_not_in_composer_lock",
			`{"advisories":[],"abandoned":{"missing/pkg":null}}`,
			validComposerLock, "", "", true,
		},
		{
			"composer_lock_with_packages_dev_only",
			validAuditEmpty,
			`{"packages":[],"packages-dev":[{"name":"vendor/pkg"}]}`,
			"/root", "composer.lock", false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			report, err := NewReport(
				strings.NewReader(tt.auditJSON),
				strings.NewReader(tt.composerLockJSON),
				tt.rootURI,
				tt.lockURI,
			)
			if tt.wantErr {
				if err == nil {
					t.Error("NewReport() unexpected success")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewReport() unexpected error: %v", err)
			}
			if report == nil {
				t.Fatal("NewReport() report is nil")
			}
			if err := report.Validate(); err != nil {
				t.Errorf("generated report failed SARIF schema validation: %v", err)
			}
		})
	}
}

func TestNewReport_Structure(t *testing.T) {
	t.Parallel()

	auditJSON := `{"advisories":[],"abandoned":[]}`
	composerLock := `{"packages":[{"name":"vendor/pkg"}],"packages-dev":[]}`

	report, err := NewReport(
		strings.NewReader(auditJSON),
		strings.NewReader(composerLock),
		"/root",
		"composer.lock",
	)
	if err != nil {
		t.Fatalf("NewReport() unexpected error: %v", err)
	}
	if report == nil {
		t.Fatal("NewReport() report is nil")
	}
	if len(report.Runs) != 1 {
		t.Fatalf("NewReport() runs len = %d, want 1", len(report.Runs))
	}
	run := report.Runs[0]
	if run.Tool.Driver.Name == nil || *run.Tool.Driver.Name != "composer" {
		t.Errorf("NewReport() tool name = %v, want composer", run.Tool.Driver.Name)
	}
}

func TestNewReport_InvalidLockWithoutFindings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		lock string
	}{
		{"missing_prod", `{"packages-dev":[]}`},
		{"missing_dev", `{"packages":[]}`},
		{"null_list", `{"packages":[],"packages-dev":null}`},
		{"object_list", `{"packages":{},"packages-dev":[]}`},
		{"null_entry", `{"packages":[],"packages-dev":[null]}`},
		{"missing_name", `{"packages":[{}],"packages-dev":[]}`},
		{"blank_name", `{"packages":[{"name":" "}],"packages-dev":[]}`},
		{"padded_name", `{"packages":[],"packages-dev":[{"name":"vendor/pkg "}]}`},
		{
			"duplicate_identity",
			`{"packages":[{"name":"Vendor/Pkg"}],"packages-dev":[{"name":"vendor/pkg"}]}`,
		},
		{
			"duplicate_identity_in_list",
			`{"packages":[{"name":"Vendor/Pkg"},{"name":"vendor/pkg"}],"packages-dev":[]}`,
		},
		{"duplicate_list_key", `{"packages":[],"packages":[],"packages-dev":[]}`},
		{
			"duplicate_key_in_package_metadata",
			`{"packages":[{"name":"vendor/pkg","extra":{"x":1,"x":2}}],"packages-dev":[]}`,
		},
		{"duplicate_key_in_unknown_field", `{"packages":[],"packages-dev":[],"extra":{"x":1,"x":2}}`},
		{"trailing_object", `{"packages":[],"packages-dev":[]} {}`},
		{"trailing_garbage", `{"packages":[],"packages-dev":[]} x`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := NewReport(
				strings.NewReader(`{"abandoned":[]}`),
				strings.NewReader(tt.lock),
				"",
				"composer.lock",
			)
			if got != nil || err == nil {
				t.Fatalf("NewReport() returned (%v, %v), want nil report and an error", got, err)
			}
		})
	}
}

func TestNewReport_AdvisoryRuleOrderIndependence(t *testing.T) {
	t.Parallel()

	forward := rulesByID(t, runSharedAdvisoryReport(t, false))
	reversed := rulesByID(t, runSharedAdvisoryReport(t, true))
	if diff := cmp.Diff(forward, reversed); diff != "" {
		t.Errorf("rules changed after reversing records (-forward +reversed):\n%s", diff)
	}
}

func TestNewReport_AdvisoryRuleDescriptions(t *testing.T) {
	t.Parallel()

	got := rulesByID(t, runSharedAdvisoryReport(t, false))

	wants := map[string]string{
		"advisory/vendor/pkg/ADV-1":   "Security advisory ADV-1 for vendor/pkg",
		"advisory/vendor/other/ADV-1": "Security advisory ADV-1 for vendor/other",
		"advisory/vendor/pkg/ADV-2":   "Other issue",
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d rules, want %d", len(got), len(wants))
	}
	for id, w := range wants {
		g := got[id]
		if g == nil {
			t.Fatalf("missing rule %q", id)
		}
		if diff := cmp.Diff(&w, g.ShortDescription.Text); diff != "" {
			t.Errorf("rule %q short description (-want +got):\n%s", id, diff)
		}
		if diff := cmp.Diff(&w, g.FullDescription.Text); diff != "" {
			t.Errorf("rule %q full description (-want +got):\n%s", id, diff)
		}
	}
}

func TestNewReport_AdvisoryRuleSeverity(t *testing.T) {
	t.Parallel()

	got := make(map[string]sarif.Properties)
	for id, rule := range rulesByID(t, runSharedAdvisoryReport(t, false)) {
		got[id] = rule.Properties.Properties
	}

	want := map[string]sarif.Properties{
		"advisory/vendor/pkg/ADV-1":   {"precision": "very-high", "security-severity": "9.0"},
		"advisory/vendor/other/ADV-1": {"precision": "very-high"},
		"advisory/vendor/pkg/ADV-2":   {"precision": "very-high"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("rule properties (-want +got):\n%s", diff)
	}
}

func TestNewReport_AdvisoryRuleHelp(t *testing.T) {
	t.Parallel()

	const sharedID = "advisory/vendor/pkg/ADV-1"
	got := rulesByID(t, runSharedAdvisoryReport(t, false))[sharedID]
	if got == nil {
		t.Fatalf("missing rule %q", sharedID)
	}

	adv1 := advisory{
		id: "ADV-1", packageName: "vendor/pkg", affectedVersions: "<2", title: "Same first line\nFirst report",
		severity: severityHigh, cve: "CVE-2023-1234",
	}
	adv2 := advisory{
		id: "ADV-1", packageName: "vendor/pkg", affectedVersions: "<3", title: "Same first line\nSecond report",
		severity: severityCritical,
	}

	want := adv1.help() + "\n---\n\n" + adv2.help()
	if diff := cmp.Diff(&want, got.Help.Markdown); diff != "" {
		t.Errorf("NewReport() rule %q Markdown help mismatch (-want +got):\n%s", sharedID, diff)
	}
}

func TestNewReport_PreservesAdvisoryResults(t *testing.T) {
	t.Parallel()

	type finding struct{ ruleID, message string }
	want := map[finding]int{
		{"advisory/vendor/pkg/ADV-1", "Package vendor/pkg (<2) is vulnerable to CVE-2023-1234"}: 3,
		{"advisory/vendor/pkg/ADV-1", "Package vendor/pkg (<3) is vulnerable to ADV-1"}:         1,
		{"advisory/vendor/pkg/ADV-2", "Package vendor/pkg (<2) is vulnerable to CVE-2023-1234"}: 1,
		{"advisory/vendor/pkg/ADV-2", "Package vendor/pkg (<2) is vulnerable to ADV-2"}:         1,
		{"advisory/vendor/other/ADV-1", "Package vendor/other (<4) is vulnerable to ADV-1"}:     1,
	}

	tests := []struct {
		name    string
		reverse bool
	}{
		{"forward", false},
		{"reversed", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			run := runSharedAdvisoryReport(t, tt.reverse)
			got := make(map[finding]int)
			for _, result := range run.Results {
				got[finding{*result.RuleID, *result.Message.Text}]++
			}

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("results with reverse=%t (-want +got):\n%s", tt.reverse, diff)
			}
		})
	}
}

func TestNewReport_IdenticalAdvisoryResults(t *testing.T) {
	t.Parallel()

	run := runSharedAdvisoryReport(t, false)
	const repeatedMessage = "Package vendor/pkg (<2) is vulnerable to CVE-2023-1234"
	var duplicates []*sarif.Result
	for _, result := range run.Results {
		if *result.RuleID == "advisory/vendor/pkg/ADV-1" && *result.Message.Text == repeatedMessage {
			duplicates = append(duplicates, result)
		}
	}
	if len(duplicates) != 3 {
		t.Fatalf("got %d repeated results, want 3", len(duplicates))
	}
	for _, result := range duplicates[1:] {
		if diff := cmp.Diff(duplicates[0], result); diff != "" {
			t.Errorf("identical records produced different results (-first +repeated):\n%s", diff)
		}
	}
}

func runSharedAdvisoryReport(t *testing.T, reverse bool) *sarif.Run {
	t.Helper()

	const (
		high = `{
				"advisoryId": "ADV-1",
				"packageName": "vendor/pkg",
				"affectedVersions": "<2",
				"title": "Same first line\nFirst report",
				"severity": "high",
				"cve": "CVE-2023-1234"
			}`
		critical = `{
				"advisoryId": "ADV-1",
				"packageName": "Vendor/Pkg",
				"affectedVersions": "<3",
				"title": "Same first line\nSecond report",
				"severity": "critical"
			}`
		otherID = `{
				"advisoryId": "ADV-2",
				"packageName": "vendor/pkg",
				"affectedVersions": "<2",
				"title": "Other issue\nMore details",
				"cve": "CVE-2023-1234"
			}`
		noTitle = `{
				"advisoryId": "ADV-2",
				"packageName": "Vendor/Pkg",
				"affectedVersions": "<2",
				"title": "  ",
				"severity": "unrecognized"
			}`
	)

	mixedCase := strings.Replace(high, "vendor/pkg", "Vendor/PKG", 1)
	active := []string{high, high, critical, otherID}
	ignored := []string{mixedCase, noTitle}
	if reverse {
		slices.Reverse(active)
		slices.Reverse(ignored)
		active, ignored = ignored, active
	}

	const lock = `{
		"packages": [{"name": "VENDOR/PKG"}, {"name": "vendor/other"}],
		"packages-dev": []
	}`
	audit := fmt.Sprintf(`{
		"advisories": {
			"vendor/pkg": [%s],
			"vendor/other": [{
				"advisoryId": "ADV-1",
				"packageName": "vendor/other",
				"affectedVersions": "<4",
				"severity": "none"
			}]
		},
		"ignored-advisories": {
			"Vendor/Pkg": [%s]
		},
		"abandoned": []
	}`, strings.Join(active, ","), strings.Join(ignored, ","))

	report, err := NewReport(strings.NewReader(audit), strings.NewReader(lock), "/root", "composer.lock")
	if err != nil {
		t.Fatalf("NewReport() unexpected error: %v", err)
	}
	return report.Runs[0]
}

func rulesByID(t *testing.T, run *sarif.Run) map[string]*sarif.ReportingDescriptor {
	t.Helper()

	rules := make(map[string]*sarif.ReportingDescriptor, len(run.Tool.Driver.Rules))
	for _, rule := range run.Tool.Driver.Rules {
		if _, exists := rules[*rule.ID]; exists {
			t.Fatalf("NewReport() duplicate rule ID %q", *rule.ID)
		}
		rules[*rule.ID] = rule
	}
	return rules
}

func TestNewReport_RuleIDCollision(t *testing.T) {
	t.Parallel()

	const lock = `{"packages":[{"name":"a/b"},{"name":"a/b/c"}],"packages-dev":[]}`
	const input = `{"advisories":{
		"a/b":[{"advisoryId":"c/d","packageName":"a/b","affectedVersions":"*"}],
		"a/b/c":[{"advisoryId":"d","packageName":"a/b/c","affectedVersions":"*"}]
	},"abandoned":[]}`
	report, err := NewReport(strings.NewReader(input), strings.NewReader(lock), "/root", "composer.lock")
	if err != nil {
		t.Fatal(err)
	}
	run := report.Runs[0]
	if got := len(run.Tool.Driver.Rules); got != 2 {
		t.Errorf("got %d rules, want 2", got)
	}
	if got := len(run.Results); got != 2 {
		t.Errorf("got %d results, want 2", got)
	}
}

func TestNewReport_ReadErrors(t *testing.T) {
	t.Parallel()

	// A reader can return the final bytes of a complete document and an
	// error together. The next read would see only EOF.
	fail := func(s string) io.Reader {
		return iotest.DataErrReader(iotest.TimeoutReader(strings.NewReader(s)))
	}
	const audit = `{"abandoned":[]}`
	const lock = `{"packages":[],"packages-dev":[]}`
	if _, err := NewReport(fail(audit), strings.NewReader(lock), "", ""); err == nil {
		t.Error("lost audit read error")
	}
	if _, err := NewReport(strings.NewReader(audit), fail(lock), "", ""); err == nil {
		t.Error("lost lock read error")
	}
	joined := func(s string) io.Reader {
		return io.MultiReader(strings.NewReader(s), iotest.ErrReader(errors.Join(io.EOF, iotest.ErrTimeout)))
	}
	if _, err := NewReport(joined(audit), strings.NewReader(lock), "", ""); err == nil {
		t.Error("accepted audit read error joined with EOF")
	}
	if _, err := NewReport(strings.NewReader(audit), joined(lock), "", ""); err == nil {
		t.Error("accepted lock read error joined with EOF")
	}
}
