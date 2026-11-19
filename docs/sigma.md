# Importing Sigma rules

`sigma-import` converts Sigma rules for macOS and Linux process creation and file events into Nightjar rules, so the public SigmaHQ corpus can run on the Nightjar engine. It converts a rule only when the result matches exactly what the Sigma rule matches. Anything it cannot express faithfully (an unknown field, an unsupported modifier, an aggregation) is reported with the reason and the rule is skipped. Nothing is approximated silently.

## Usage

```
cargo run -p nightjar-detect --bin sigma-import -- --out rules/sigma path/to/sigma/rules
```

Inputs are files or directories; directories are searched recursively for `.yml` and `.yaml`. One Nightjar rule is written per converted Sigma rule, named `<id>.yml`.

| Option | Effect |
| --- | --- |
| `--out DIR` | Where converted rules go (default `sigma-out`). |
| `--dry-run` | Convert and report, write nothing. |
| `--private-paths` | Also match the `/private` form of values anchored at `/tmp`, `/var` or `/etc` (see Limitations). Off by default. |

The report has one line per file, notes for metadata that changed form, and a summary:

```
ok    rules/linux/proc_creation_lnx_reverse_shell.yml -> sigma-bash-reverse-shell-via-dev-tcp-8f4a2d6c
ok    rules/macos/proc_creation_macos_spctl_disable.yml -> sigma-gatekeeper-disabled-via-spctl-6a0f4c8e
      note: level informational has no Nightjar equivalent; written as severity low
skip  rules/linux/proc_creation_lnx_sudo_as_root_user.yml: unsupported field 'User': Nightjar records the numeric uid, not a user name

converted 18 of 25, skipped 7
```

Every generated rule is parsed with `Rule::parse` before it is written, so the output always loads.

## Rule ids

Ids are `sigma-<title slug>-<first 8 hex digits of the Sigma id>`, for example `sigma-silent-screen-capture-9b2c5e7a`. They are stable across runs. A Sigma rule without an id gets a hash of its title instead.

## Log sources

| Sigma logsource | Nightjar `kind` |
| --- | --- |
| `product: macos` or `linux`, `category: process_creation` | `exec` |
| `category: file_event` | `file_create`, `file_write`, `file_rename` |
| `category: file_rename` | `file_rename` |
| `category: file_delete` | `file_delete` |

Any other product, any other category, and any logsource with a `service` are skipped.

## Field mapping

| Sigma field | Nightjar field | Categories |
| --- | --- | --- |
| `Image` | `proc.path` (the new image for exec, the acting process for file events) | all |
| `CommandLine` | `cmdline` (argv joined by spaces) | process_creation |
| `ParentImage` | `parent.path` | process_creation |
| `ParentCommandLine` | `parent.cmdline` | process_creation |
| `CurrentDirectory` | `cwd` | process_creation |
| `TargetFilename` | `path` (`to` for file_rename) | file_event, file_delete, file_rename |
| `SourceFilename` | `from` | file_rename |

Fields that are reported and skipped:

| Sigma field | Why |
| --- | --- |
| `User` | Nightjar records the numeric uid, not a user name. |
| `OriginalFileName` | PE version metadata. macOS and Linux binaries have nothing equivalent. The code signing identifier also survives renames but holds different values (`com.apple.curl`, not `curl`), so mapping one onto the other would change what matches. |
| `ProcessId`, `ParentProcessId` | Rules cannot match on pid. |
| anything else (`Hashes`, `LogonId`, `Product`, `Company` and so on) | No equivalent in Nightjar telemetry. |

## Values and modifiers

Sigma matching is case insensitive unless a rule says otherwise, and so is Nightjar's, so plain values keep their meaning.

| Sigma | Nightjar |
| --- | --- |
| plain value, no wildcards | exact match (`field: value`) |
| `contains`, `startswith`, `endswith` | the same modifier |
| value with `*` or `?` | an anchored, case insensitive `re`. `*` becomes `.*` and `?` becomes `.`, so both cross `/` as in Sigma (Nightjar's own `glob` stops at `/`, so it is not used). Everything else is escaped. |
| `\*`, `\?`, `\\` | literal `*`, `?`, `\`. A backslash before any other character stays a backslash. |
| list of values | any of them; with `all`, all of them (`|all`) |
| `re` | `re` with `(?-i)` prepended, because Sigma regexes are case sensitive. `re|i`, `re|m` and `re|s` set the matching inline flags. The pattern is matched anywhere in the value unless it anchors itself. |
| `cased` | an escaped, case sensitive `re` with the same anchoring |
| `windash` | every combination of the five dash characters pySigma uses (hyphen, slash, en dash, em dash, horizontal bar) at each `-` or `/` that starts a word, capped at three positions |
| `base64` | the encoded value |
| `base64offset` (with `contains`) | the three alignment variants, computed as pySigma does |
| `exists` | `exists` |
| `null` | `exists: false` |
| numbers and booleans | compared as text, as Sigma does for string fields |

A value that starts with `$` is written as an escaped regex, because Nightjar reads a leading `$` as a sequence capture.

Skipped: `cidr`, `fieldref`, `expand`, `gt`, `gte`, `lt`, `lte`, `utf16`, `utf16le`, `utf16be`, `wide`, any unknown modifier, `base64offset` without `contains`, wildcards under a base64 modifier, and regexes that use syntax the Rust `regex` crate lacks (lookahead, lookbehind, backreferences).

## Conditions

Conditions are parsed with the usual precedence (`not` binds tightest, then `and`, then `or`) and parentheses, and turned into Nightjar `all`, `any` and `not` blocks.

| Sigma | Nightjar |
| --- | --- |
| `a and b`, `a or b`, `not a`, `( ... )` | `all`, `any`, `not` |
| `1 of selection_*`, `any of selection_*` | `any` over the matching identifiers |
| `all of selection_*` | `all` over them |
| `1 of them`, `all of them` | the same over every identifier not starting with `_` |
| a list of conditions | `any` over them |
| a selection that is a map | all of its fields |
| a selection that is a list of maps | any of the maps |

Skipped: aggregations (`| count() by ...`), `timeframe`, `near`, quantifiers other than 1, any and all (`2 of ...`), keyword selections (bare values with no field), correlation rules, and multi document rule collections (`action: global`).

## Metadata

| Sigma | Nightjar |
| --- | --- |
| `title` | `title` |
| `description` | `description`, followed by a line naming the Sigma id, author and license, which the Detection Rule License asks for |
| `level` | `severity`. `informational` becomes `low` with a note. A rule with no level is skipped. |
| `attack.<tactic>` tags | `tactic` (hyphens become underscores). Nightjar has one tactic per rule, so the first is kept and the rest are listed in a note. With no tactic tag the tactic is `unknown`, with a note. |
| `attack.tNNNN` tags | `techniques` |
| `references` | `references` |
| `falsepositives` | `false_positives` |
| `status: deprecated` or `unsupported` | skipped |

The `summary` is generated per category: `{parent.name} started {proc.name}: {cmdline}` for exec and `{proc.name} wrote {path}` for file events.

## Coverage on the bundled corpus

`crates/detect/tests/sigma/` holds 25 hand written rules in the SigmaHQ style: 18 convert and 7 are skipped, one for each reason below.

| Reason | Rules |
| --- | --- |
| `timeframe` with a `count()` aggregation | 1 |
| unsupported field `User` | 1 |
| unsupported field `OriginalFileName` | 1 |
| keyword selection | 1 |
| product `windows` | 1 |
| regex with lookahead | 1 |
| unsupported modifier `fieldref` | 1 |

`crates/detect/tests/sigma_import.rs` runs the importer on that corpus, checks the report, loads every output with `Rule::parse`, and for 17 converted rules feeds `Engine` a matching synthetic event and at least one near miss that must stay quiet. The near misses pin down the semantics that are easy to get wrong: an exact value does not match a longer path, wildcards are anchored, `re` stays case sensitive, `cased` excludes only the exact case, a `not` filter on the parent suppresses the alert, and `base64offset` matches the payload at all three byte alignments.

## Limitations

- On macOS, file events report `/private/tmp/...`, `/private/var/...` and `/private/etc/...`, while Sigma rules are written with `/tmp`, `/var` and `/etc`. By default the importer keeps the values as written, so a rule anchored at `/tmp/` will not match `/private/tmp/...`. `--private-paths` adds the `/private` form to exact and `startswith` values on path fields (`Image`, `ParentImage`, `TargetFilename`, `SourceFilename`, `CurrentDirectory`) that begin with those directories. `contains` and `endswith` values match both forms already. User written `re` patterns are not rewritten.
- Sigma regexes are PCRE flavoured. Patterns that compile in Rust `regex` are kept as written; small differences (Unicode classes, `\b` on non ASCII text) are not detected.
- `ParentCommandLine` and `ParentImage` need the parent's exec to be known to the engine (from its cache or the server's process table). An exec whose parent Nightjar has never seen will not match a parent condition, as for native Nightjar rules.
- Sigma's Linux rules assume Linux telemetry. Nightjar's agent runs on macOS today, so imported Linux rules load and match synthetic events but will only see real traffic once a Linux agent exists.
- Only process creation and file categories are imported. Network, DNS, module load and auditd or syslog service rules are skipped.
