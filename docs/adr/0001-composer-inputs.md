# Keep the original lock file for SARIF locations and fingerprints

Read each input in full and require exactly one JSON document.

Require at least one of `advisories`, `ignored-advisories`, or `abandoned` in the audit report. Composer can omit `advisories` when advisory checks are disabled and still report abandoned packages. Each section accepts an object, an empty array, or `null`.

Require at least one of `packages` or `packages-dev` in the lock file. Each accepts an array or `null`.

In both inputs, a section set to `null` counts as present and empty. Treat a package’s `null` advisory list as empty too. In `abandoned`, a `null` replacement still reports the package as abandoned with no suggested replacement.

Validate each package as it is decoded and store its location in a shared map. This catches duplicate names across both lists and stops at the first invalid package without allocating space for the rest.

Use JSON token offsets in the original lock file to locate each complete `name` field, including fields that span lines. Count columns in UTF-16 code units. Preserve GitHub's line fingerprint algorithm even when distinct fields on one line share a fingerprint.

Keeping the source bytes simplifies both location tracking and fingerprinting. Benchmark time and allocations on small, medium, and large inputs before optimizing memory use or introducing streaming.
