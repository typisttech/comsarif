# ComSARIF conversion contract

ComSARIF targets the latest version of Composer and GitHub code scanning.
It accepts structurally compatible inputs without checking the Composer version.
The [glossary](GLOSSARY.md) defines the terms used here.

## Input documents

Each file contains exactly one JSON object. Surrounding whitespace is valid.
Empty input, trailing data, and duplicate object keys anywhere in either
document are errors. Unknown fields have no effect on conversion.

ComSARIF stops at the first validation error, even if the audit has no
findings. Errors identify the field, package, and array index where applicable.
If several errors exist, their reporting order is unspecified.

### Audit report

The smallest accepted audit report is `{"abandoned":[]}`. Composer can also
include `filter`, `cooldown`, and `unreachable-repositories`. ComSARIF ignores
their types and contents and makes no claim about audit completeness.

| Section | Presence | Value when populated |
| --- | --- | --- |
| `advisories` | Optional | Map of package names to arrays of advisory records |
| `ignored-advisories` | Optional | Same as `advisories` |
| `abandoned` | Required | Map of package names to replacement strings or `null` |

Each of these three sections accepts `[]` or `{}` when empty. A section
cannot be `null` or a nonempty array. Within an advisory section, each
package's value must be an array. An empty list is valid. A package with
no findings needs no lock entry.

In `abandoned`, a blank string or `null` means the package is abandoned
without a suggested replacement. The package still produces a result.

### Advisory records

Both advisory sections follow the same rules. A package can appear in both
sections and in `abandoned` at the same time.

| Field | Accepted values |
| --- | --- |
| `advisoryId` | Required nonblank string. Any identifier format is valid. |
| `packageName` | Required package name matching the enclosing key by package identity. |
| `affectedVersions` | Required nonblank string. ComSARIF trusts Composer's version matching. |
| `title`, `cve`, `link`, `reportedAt`, `composerRepository` | Optional strings. ComSARIF skips URL and timestamp format checks. |
| `severity` | Optional string. Unrecognized values count as unknown and disappear from help. |
| `sources` | Optional array of advisory sources. |

Optional fields accept `null`. Other incorrect types fail validation.
A blank string contains no characters after trimming whitespace.

Each source object can contain `name` and `remoteId`, both optional strings.
Keep a source if either field is nonblank. Skip a source if both fields
are absent, null, or blank. Also skip an empty array in place of a source
object. Reject other incorrect types. Ignore `ignoreReason` and other
unrecognized advisory fields.

### Lock file and package matching

The smallest accepted lock file is `{"packages":[],"packages-dev":[]}`.
Both fields must be arrays, even when empty. Each entry must be an object
with a package `name`. ComSARIF ignores other lock metadata, including
versions, hashes, and `plugin-api-version`.

Package names must be nonblank strings without surrounding whitespace.
This applies to lock entries, audit map keys, and advisory `packageName`
fields. ComSARIF assumes Composer's naming conventions without checking
the full syntax.

Compare names using ASCII lowercase. Reject duplicate package identities
within or across the two lock lists. Every finding must match a locked
package. Locked packages without findings are valid.

Use ASCII lowercase for package names in rule IDs, generated descriptions,
messages, replacement suggestions, and Markdown help. Preserve the case of
advisory IDs and the original title text. See [the input decision](docs/adr/0001-composer-inputs.md).

## SARIF output

A valid pair of inputs with no findings produces a successful report with
zero results and no warnings. Rule and result order is unspecified.

| Composer input | Rule ID | Results |
| --- | --- | --- |
| Advisory in either section | `advisory/{lowercasePackageName}/{advisoryId}` | One per record, including identical repeats |
| Abandoned package | `abandoned` | One per abandoned package entry |

Advisories with the same package identity and advisory ID share one rule.
Keep different advisory IDs separate even when their CVE or GHSA matches.
Use the existing ID format without suffixes or additional checks for
collisions caused by malformed package names.

Active and ignored advisories produce results on equal terms. ComSARIF
neither marks the source section nor suppresses ignored advisories.
Each result keeps its record's message and the locked package's location
and fingerprint. Identical records produce identical results. Results
carry no custom advisory properties.

Location columns are one-based UTF-16 code units in the original lock file
text, with an exclusive end column. The SARIF run declares
`columnKind: utf16CodeUnits`.

### Shared advisory rule metadata

Derive the following values independently of input order. Preserve existing
single-record formatting when the rules below allow it.

- **Severity** uses the highest recognized value. In descending order, the
  values are `critical` (9.0), `high` (7.0), `medium` (4.0), `low` (0.1),
  and `none`. Omit `security-severity` if no positive score applies.
- **Description** uses the existing title-based description when all
  nonblank titles agree. With no usable title or conflicting titles, use
  `Security advisory {advisoryId} for {packageName}`.
- **Markdown help** includes each record's rendered help, including its
  own recognized severity. Keep one copy of each distinct Markdown string.
  Sort the strings lexicographically and separate them with a Markdown
  horizontal rule (`---`). Keep every corresponding result.

ComSARIF targets [GitHub's documented SARIF fields](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).
GitHub enforces upload limits and controls alert tracking. ComSARIF keeps
all results regardless of those limits. Separate results can share a rule,
location, and fingerprint. GitHub does not guarantee a separate alert for
each result.

See [the decision on repeated advisory IDs](docs/adr/0002-advisory-rules-and-results.md).
