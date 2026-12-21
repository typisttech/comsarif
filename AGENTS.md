## Commands

```bash
# Run all tests
go test -race -shuffle=on ./...

# Integration tests use the testscript framework; scripts live in `cmd/comsarif/testdata/script/*.txt`
# To regenerate golden output
UPDATE_SCRIPTS=1 go test ./cmd/comsarif

# Run linters
golangci-lint run
# Fix linting issues
golangci-lint run --fix
```

## SARIF ordering

Treat SARIF rule and result order as unspecified. For stable golden comparisons,
sort complete finding lines in the `findings` test helper, preserving duplicates.

## Composer inputs and SARIF

When changing validation, package matching, or SARIF output, follow the
[conversion contract](CONVERSION.md). Use the [glossary](GLOSSARY.md) for terminology.

Advisory IDs can repeat within a package and across packages. Share one rule
per lowercase package name and advisory ID. Preserve one result per record,
even for identical records or records from different audit sections.
When testing repeated IDs, check rule counts and result counts separately.
Reverse the input records to verify that shared rule metadata stays the same.
