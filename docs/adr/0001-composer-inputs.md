# Validate the Composer data needed for conversion

ComSARIF targets the latest version of Composer. Validate the structure and
fields needed to report findings and locate packages. A malformed input must fail even when
it would otherwise produce an empty report. Composer owns dependency resolution,
version matching, and audit completeness.

[Composer 2.11.2](https://github.com/composer/composer/blob/2.11.2/src/Composer/Advisory/Auditor.php#L155-L175)
always writes `advisories`. Starting with
[2.11.3](https://github.com/composer/composer/blob/2.11.3/src/Composer/Advisory/Auditor.php#L160-L185),
Composer omits it when advisory checks are disabled. Both write `abandoned`,
even when empty. Requiring that section lets ComSARIF recognize an audit
without depending on policy checks it ignores.

The audit report has no Composer version field. The lock file's
`plugin-api-version` identifies the plugin API. A runtime version check would
give a misleading compatibility signal. The [input contract](../../CONVERSION.md)
therefore checks the data directly.

Composer [lowercases package names](https://github.com/composer/composer/blob/2.11.4/src/Composer/Package/BasePackage.php#L76-L99)
for advisory lookup and [preserves the original spelling](https://github.com/composer/composer/blob/2.11.4/src/Composer/Package/Dumper/ArrayDumper.php#L44)
in the lock file. Use ASCII lowercase for identity so a finding matches its
locked package even when the spelling differs. Use the same lowercase name
for display so changes in input case cannot change the generated description
or create duplicate help entries.
