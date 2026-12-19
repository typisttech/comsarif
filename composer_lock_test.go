package comsarif

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestParseRegions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		json    string
		want    string
		wantReg region
	}{
		{
			"name_only_field",
			`{"name":"vendor/pkg"}`,
			"vendor/pkg",
			region{startLine: 2, endLine: 2, startColumn: 2, endColumn: 21},
		},
		{
			"name_after_other_fields",
			`{"version":"1.0","name":"vendor/pkg"}`,
			"vendor/pkg",
			region{startLine: 2, endLine: 2, startColumn: 18, endColumn: 37},
		},
		{
			"name_before_other_fields",
			`{"name":"vendor/pkg","version":"1.0","description":"foo"}`,
			"vendor/pkg",
			region{startLine: 2, endLine: 2, startColumn: 2, endColumn: 21},
		},
		{
			"name_with_nested_object_before_it",
			`{"extra":{"key":"val"},"name":"vendor/nested"}`,
			"vendor/nested",
			region{startLine: 2, endLine: 2, startColumn: 24, endColumn: 46},
		},
		{
			"name_with_array_field",
			`{"keywords":["a","b"],"name":"vendor/arr"}`,
			"vendor/arr",
			region{startLine: 2, endLine: 2, startColumn: 23, endColumn: 42},
		},
		{
			"many_fields_before_name",
			`{"a":"1","b":"2","c":"3","d":"4","name":"vendor/many"}`,
			"vendor/many",
			region{startLine: 2, endLine: 2, startColumn: 34, endColumn: 54},
		},
		{
			"multiline_object_name_on_own_line",
			`{
"version":"1.0",
"name":"vendor/multi"
}`,
			"vendor/multi",
			region{startLine: 4, endLine: 4, startColumn: 1, endColumn: 22},
		},
		{
			"name_with_deeply_nested_field_before_it",
			`{"require":{"php":"^8.0","ext-json":"*"},"name":"vendor/pkg2"}`,
			"vendor/pkg2",
			region{startLine: 2, endLine: 2, startColumn: 42, endColumn: 62},
		},
		{
			"name_with_boolean_field_before_it",
			`{"abandoned":false,"name":"vendor/pkg3"}`,
			"vendor/pkg3",
			region{startLine: 2, endLine: 2, startColumn: 20, endColumn: 40},
		},
		{
			"name_with_null_field_before_it",
			`{"homepage":null,"name":"vendor/pkg4"}`,
			"vendor/pkg4",
			region{startLine: 2, endLine: 2, startColumn: 18, endColumn: 38},
		},
		{
			"nested_name_inside_extra_before",
			`{"extra":{"foo":{"name":"psr/log"}},"name":"monolog/monolog"}`,
			"monolog/monolog",
			region{startLine: 2, endLine: 2, startColumn: 37, endColumn: 61},
		},
		{
			"nested_name_inside_extra_after",
			`{"name":"monolog/monolog","extra":{"foo":{"name":"psr/log"}}}`,
			"monolog/monolog",
			region{startLine: 2, endLine: 2, startColumn: 2, endColumn: 26},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := []byte("{\"packages-dev\":[{\"name\":\"dev/pkg\"}],\"packages\":[\n" + tt.json + "]}")
			regs, err := parseRegions(data)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.wantReg, regs[tt.want], cmp.AllowUnexported(region{})); diff != "" {
				t.Errorf("region mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNewRegions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		json string
		key  string
		want region
	}{
		{
			"simple",
			`{
    "packages": [
        {"name": "vendor/foo"}
    ]
}
`,
			"vendor/foo",
			region{startLine: 3, endLine: 3, startColumn: 10, endColumn: 30, hash: "983435fd84409b6b:1"},
		},
		{
			"nested_name_in_packages_before",
			`{
    "packages": [
        {"extra":{"foo":{"name":"psr/log"}},"name":"monolog/monolog"},
        {"name":"psr/log"}
    ]
}`,
			"psr/log",
			region{startLine: 4, endLine: 4, startColumn: 10, endColumn: 26, hash: "5a87f14a83c2596e:1"},
		},
		{
			"nested_name_in_packages_after",
			`{
    "packages": [
        {"name":"psr/log"},
        {"name":"monolog/monolog","extra":{"foo":{"name":"psr/log"}}}
    ]
}`,
			"psr/log",
			region{startLine: 3, endLine: 3, startColumn: 10, endColumn: 26, hash: "22ad75b9acc5ec51:1"},
		},
		{
			"nested_name_in_packages_dev_before",
			`{
    "packages-dev": [
        {"extra":{"foo":{"name":"psr/log"}},"name":"monolog/monolog"},
        {"name":"psr/log"}
    ]
}`,
			"psr/log",
			region{startLine: 4, endLine: 4, startColumn: 10, endColumn: 26, hash: "5a87f14a83c2596e:1"},
		},
		{
			"nested_name_in_packages_dev_after",
			`{
    "packages-dev": [
        {"name":"psr/log"},
        {"name":"monolog/monolog","extra":{"foo":{"name":"psr/log"}}}
    ]
}`,
			"psr/log",
			region{startLine: 3, endLine: 3, startColumn: 10, endColumn: 26, hash: "22ad75b9acc5ec51:1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			regs, err := newRegions(strings.NewReader(tt.json))
			if err != nil {
				t.Fatalf("newRegions() unexpected error: %v", err)
			}
			got, ok := regs[tt.key]
			if !ok {
				t.Fatalf("newRegions() missing key %q", tt.key)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(region{})); diff != "" {
				t.Errorf("newRegions() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNewRegions_keys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		json     string
		wantKeys []string
	}{
		{"null_list", `{"packages":null}`, nil},
		{"null_dev_list", `{"packages-dev":null}`, nil},
		{"null_list_with_dev", `{"packages":null,"packages-dev":[{"name":"vendor/dev"}]}`, []string{"vendor/dev"}},
		{"empty_dev_array", "{\"packages-dev\":[]} \r\n", nil},
		{"empty_packages_array", `{"packages":[]}`, nil},
		{"single_package_in_packages", `{"packages":[{"name":"vendor/foo"}]}`, []string{"vendor/foo"}},
		{
			"multiple_packages_in_packages",
			`{"packages":[{"name":"vendor/foo"},{"name":"vendor/bar"}]}`,
			[]string{"vendor/foo", "vendor/bar"},
		},
		{"single_package_in_packages_dev", `{"packages-dev":[{"name":"vendor/dev"}]}`, []string{"vendor/dev"}},
		{
			"both_packages_and_packages_dev",
			`{"packages":[{"name":"vendor/foo"}],"packages-dev":[{"name":"vendor/dev"}]}`,
			[]string{"vendor/foo", "vendor/dev"},
		},
		{
			"unknown_top_level_key_skipped",
			`{"content-hash":"abc123","packages":[{"name":"vendor/foo"}]}`,
			[]string{"vendor/foo"},
		},
		{
			"unknown_key_with_object_value_skipped",
			`{"extra":{"key":"val"},"packages":[{"name":"vendor/foo"}]}`,
			[]string{"vendor/foo"},
		},
		{
			"unknown_key_with_array_value_skipped",
			`{"aliases":["a","b"],"packages":[{"name":"vendor/foo"}]}`,
			[]string{"vendor/foo"},
		},
		{
			"package_with_many_fields_before_name",
			`{"packages":[{"a":"1","b":"2","c":"3","d":"4","name":"vendor/many"}]}`,
			[]string{"vendor/many"},
		},
		{
			"nested_packages_key_not_parsed_as_top_level",
			`{"packages":[{"name":"vendor/foo","packages":[{"name":"nested/pkg"}]}]}`,
			[]string{"vendor/foo"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := newRegions(strings.NewReader(tt.json))
			if err != nil {
				t.Fatalf("newRegions() unexpected error: %v", err)
			}
			gotKeys := slices.Sorted(maps.Keys(got))

			opts := cmp.Options{
				cmpopts.SortSlices(func(a, b string) bool { return a < b }),
				cmpopts.EquateEmpty(),
			}
			if diff := cmp.Diff(tt.wantKeys, gotKeys, opts); diff != "" {
				t.Errorf("newRegions() keys mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseRegions_stopsAtFirstInvalidPackage(t *testing.T) {
	t.Parallel()

	// A later type error must not mask the first invalid package.
	for _, tt := range []struct {
		name string
		lock string
		want string
	}{
		{"missing", `{"packages":[{"name":"a/b"},{},42]}`, "missing or empty package name"},
		{"empty", `{"packages-dev":[{"name":""},42]}`, "missing or empty package name"},
		{"duplicate", `{"packages":[{"name":"a/b"}],"packages-dev":[{"name":"a/b"},42]}`, `duplicate package "a/b"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseRegions([]byte(tt.lock))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("parseRegions() error = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestNewRegions_errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		json string
	}{
		{"not_an_array", `{"packages":{}}`},
		{"null_package", `{"packages":[null]}`},
		{"null_name", `{"packages":[{"name":null}]}`},
		{"boolean_name", `{"packages":[{"name":true}]}`},
		{"object_name", `{"packages":[{"name":{}}]}`},
		{"array_name", `{"packages":[{"name":[]}]}`},
		{"nested_name_only", `{"packages":[{"extra":{"name":"a/b"}}]}`},
		{"duplicate_name_field", `{"packages":[{"name":"a/b","name":"c/d"}]}`},
		{"empty_input", ``},
		{"empty_object", `{}`},
		{"unrelated_object", `{"advisories":[]}`},
		{"second_document", `{"packages":[]}{}`},
		{"trailing_data", `{"packages":[]}garbage`},
		{"not_an_object_array", `[]`},
		{"not_an_object_string", `"hello"`},
		{"malformed_JSON", `{bad}`},
		{"truncated_object", `{"packages":[`},
		{"unterminated_packages_string", `{"packages":"unterminated`},
		{
			"duplicate_package_across_arrays",
			`{"packages":[{"name":"vendor/foo"}],"packages-dev":[{"name":"vendor/foo"}]}`,
		},
		{"package_missing_name", `{"packages":[{"version":"1.0"}]}`},
		{"package_with_empty_name", `{"packages":[{"name":""}]}`},
		{"package_name_is_number", `{"packages":[{"name":42}]}`},
		{"duplicate_package_within_same_array", `{"packages":[{"name":"vendor/foo"},{"name":"vendor/foo"}]}`},
		{"truncated_unknown_string_value", `{"content-hash":`},
		{"truncated_unknown_object_value", `{"extra":{"a":`},
		{"truncated_unknown_array_value", `{"aliases":["a",`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := newRegions(strings.NewReader(tt.json))
			if err == nil {
				t.Fatal("newRegions() unexpected success")
			}
		})
	}
}
