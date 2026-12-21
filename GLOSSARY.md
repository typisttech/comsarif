# ComSARIF glossary

ComSARIF connects findings in a Composer audit report to packages in a Composer lock file.

## Composer

**Audit report**:
The JSON output of `composer audit --format=json`. An omitted `advisories` section
can mean Composer skipped advisory checks. An empty array means the check found
no advisories outside the ignore list.

**Locked package**:
A dependency listed in `packages` or `packages-dev` in `composer.lock`.

**Package identity**:
The package name with ASCII letters in lowercase. Composer can spell the same
package `Vendor/Pkg` in the lock file and `vendor/pkg` in the **audit report**.

**Advisory record**:
One entry in a package's `advisories` or `ignored-advisories` list in an
**audit report**. Two identical entries count as two records.

**Advisory ID**:
The identifier a repository assigns to an advisory. Several **advisory records**
can share an ID, even for the same package.

**Advisory source**:
A reference to an external advisory database, identified by its name, the
database's identifier for the advisory, or both.

**Abandonment**:
A report that a package is abandoned. Composer can suggest a replacement.

## GitHub code scanning

**SARIF rule**:
A description shared by findings with the same rule ID. An advisory rule
covers one **package identity** and **advisory ID** pair.

**SARIF result**:
One reported occurrence of a **SARIF rule** at a location in the lock file.
Each **advisory record** and each **abandonment** contributes one result.

**GitHub alert**:
A finding that GitHub tracks across analyses. The number of alerts can differ
from the number of **SARIF results**.
