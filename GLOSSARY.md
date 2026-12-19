# ComSARIF

ComSARIF connects findings from a Composer audit to the affected packages in a Composer lock file.

## Language

**Audit report**:
Composer’s JSON output from `composer audit --format json`. ComSARIF reads `advisories`, `ignored-advisories`, and `abandoned`. Composer omits `advisories` when advisory checks are disabled. An empty `advisories` array means the check ran and found no unignored advisories.

**Package name field**:
The `name` field of a package entry in `packages` or `packages-dev` in the Composer lock file.

**Finding location**:
The span from the opening quote of the **package name field** through the closing quote of its value. Packages on the same line have distinct finding locations.
