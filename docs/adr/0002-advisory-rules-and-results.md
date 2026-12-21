# Share advisory rules and preserve every Composer record

Composer [combines advisory lists from multiple repositories](https://github.com/composer/composer/blob/2.11.4/src/Composer/Repository/RepositorySet.php#L308-L329).
An advisory ID can recur within a package. Rejecting repeated IDs would reject
valid reports. Selecting one record could hide a higher severity or a different
affected version range.

Give each package and advisory ID pair one stable rule ID. Emit one result
per record across both advisory sections. Repository order and metadata changes
must never renumber rules. A shared CVE or GHSA alone cannot establish that
two advisory IDs refer to the same issue.

[GitHub documents](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support#supported-properties)
security severity and Markdown help on rules. It gives no guarantee that
custom result properties appear in alerts. Use the highest recognized
severity and include each distinct rendered help entry in a stable order.
This keeps conflicting details visible without choosing a preferred repository.

For example, three records for `vendor/pkg` and `ADV-1` include two identical
high severity records and one critical record. They produce one critical rule,
two help entries, and three results. The same ID on another package gets a
separate rule.

Results share the rule's help. GitHub may display fewer alerts than results,
and a result does not identify which help entry came from its record.
See the [SARIF contract](../../CONVERSION.md#sarif-output) for the aggregation rules.
