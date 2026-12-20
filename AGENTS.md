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

## Input assumptions

Assume advisory IDs are unique within each package. Different packages can
share an advisory ID. Skip duplicate detection and deduplication for advisory IDs.
