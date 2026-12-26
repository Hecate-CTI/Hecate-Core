# Local Sigma evaluator capabilities

`SigmaEvaluator` is an offline, single-event evaluator. It validates the complete
rule before matching: unsupported or invalid features populate `errors` and no
event can match, including through `not` or another successful selection.
Callers must report unsupported evaluation separately from detection misses.

| Feature | Local behavior |
| --- | --- |
| Selections | Field maps, lists of maps (OR), fields within maps (AND) |
| Values | Scalars, lists (OR), `all` lists (AND), missing/null distinct from empty string |
| Conditions | `and`, `or`, `not`, parentheses, numeric/`1`/`any`/`all of` selections and wildcards |
| Strings | Sigma wildcards and escapes; case-insensitive unless `cased` |
| String modifiers | `contains`, `startswith`, `endswith`, `windash`, `cased`, `all` |
| Encoding modifiers | `base64`, `base64offset`, `utf16`, `utf16le`, `wide` (approximate local matching; native backend recommended for full fidelity) |
| Presence | `exists: true/false`; null/empty values are present |
| Regex | `re` case-sensitive by default; `re\|i`, `re\|m`, `re\|s` flags |
| Network/numeric | `cidr`, `gt`, `gte`, `lt`, `lte`; finite comparisons |
| Fields | Case-insensitive names, nested fields and documented telemetry aliases |
| Unsupported | `fieldref`, keyword selections, time windows, aggregation, correlation, unknown or incompatible modifiers |

Native SIEM evaluation remains a separate evidence source with its own semantics
and capabilities.

Logsource matching is permissive for absent event metadata unless
`strict_logsource=True`; present category/product mismatches reject events.
A local match alone proves neither execution, telemetry ingestion nor alert firing.
These checks are the caller's responsibility.

Modifier semantics follow the [Sigma specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md).

## Native translation checks

Native output still needs platform testing against representative telemetry.
The translator preserves typed Windows regex, network and numeric conditions
across the supported development and Runner environments. Splunk uses one
Boolean `where` expression for regex alternatives and negations. This can
start with a broad search. Select the appropriate index, source and time
range before use. DNS image searches require process-attributed DNS data.

Use the optional top-level `x_hecate_file_activity: write` on a Sigma
`file_event` rule only when the collection contract is file creation or
modification. Elastic and Defender add event action constraints. The other
targets issue `WRITE_SOURCE_REQUIRED` and require a write-only input stream.
The local Sigma evaluator assumes the caller selected the correct stream.
Do not apply this option to a rule investigating deletion or access.
Changing the metadata changes the rule digest. Rebind reviewed examples to
the new digest and verify them again before promotion.

A basename field can represent a complete filename or a suffix beginning at
the final path separator. A directory-specific condition requires the full
path. If the mapping cannot represent the required constraint, review the
conversion failure before making the rule available on that platform.
