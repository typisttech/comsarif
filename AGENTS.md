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

Keep SARIF rules and results deterministic. Process advisories, ignored advisories,
then abandoned packages. Sort package keys within each section and preserve the
order of advisories within each package.

## Input assumptions

Assume advisory IDs are unique within each package. Different packages can
share an advisory ID. Skip duplicate detection and deduplication for advisory IDs.
