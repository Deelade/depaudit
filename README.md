# depaudit

[![CI](https://github.com/Deelade/depaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/depaudit/actions/workflows/ci.yml)

Offline dependency and SBOM risk auditor. depaudit reads `requirements.txt`, `package.json`, `go.mod` and CycloneDX JSON files, flags risky dependencies with 16 rules mapped to stable IDs and severities, and reports them as text or JSON. Written in Python 3.10+ with zero external dependencies.

## Why

Most build risk hides in plain sight in the manifest: `latest` tags, ranges that move on every install, git URLs that track a branch, local paths that break on other machines, copyleft licenses and duplicate entries that resolve differently in different tools. depaudit is a fast offline check you can run in a terminal or CI job before a dependency change reaches a build.

## How it works

1. **Detect** the input format from the file name and content: a JSON document is `package.json` (has `dependencies`, `devDependencies` or `optionalDependencies`) or CycloneDX (`bomFormat: CycloneDX` or `specVersion` with `components`); a `module` line or `go.mod` name selects Go; `.txt`, `.in`, `.pip` or a `requirements*` name selects pip requirements.
2. **Parse** every dependency into a component with name, version, constraint, ecosystem, scope, line and raw text. Requirements support exact pins, ranges, bare names, extras, environment markers, comments, backslash continuations, `--hash` options, editable/local paths, direct references (`name @ url`), git and archive URLs, and `-r`/`-c` includes. `go.mod` supports single and block `require`, `// indirect`, single and block `replace`, and skips `exclude`/`retract`. CycloneDX supports `group`/`name`/`version` and license ids, names and expressions.
3. **Evaluate** component rules and manifest rules, then sort findings by severity (critical, high, medium, low), file, line and rule ID.
4. **Report** text or JSON, with component inventory included in both.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m depaudit audit PATH [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m depaudit rules
python -m depaudit --version
```

`PATH` is one manifest or SBOM file. Auto-detection uses the file name and content, so a renamed file still works when its content is clear.

### Example: audit the bundled requirements file

```
$ python -m depaudit audit examples/messy-requirements.txt
depaudit 1.0.0: audited examples/messy-requirements.txt (requirements, 11 components), 10 findings (critical 0, high 1, medium 6, low 3)

[HIGH] DEP-005 Insecure HTTP dependency URL - examples/messy-requirements.txt line 8 (legacy-tool)
  Dependency legacy-tool is downloaded over plain HTTP.
  Evidence: name=legacy-tool; url=http://downloads.internal.example/legacy_tool-1.0.0-py3-none-any.whl
  Fix: Use HTTPS with a pinned hash, or an internal HTTPS mirror.

[MEDIUM] DEP-001 Unpinned dependency - examples/messy-requirements.txt line 2 (requests)
  Dependency requests uses a version range instead of an exact pin.
  Evidence: name=requests; constraint=>=2.31.0
  Fix: Pin the exact version (for example name==1.2.3) and update it on purpose.
...
[LOW] DEP-015 Referenced requirements file not audited - examples/messy-requirements.txt line 12
  Included requirements file is not followed by this audit: -r base-requirements.txt
  Evidence: include=-r base-requirements.txt
  Fix: Audit the referenced file too, or flatten the requirements list.
```

That run exits with code `1` because findings exist at or above the default `--min-severity low` threshold.

### Example: clean manifest

```
$ python -m depaudit audit examples/clean-requirements.txt
depaudit 1.0.0: audited examples/clean-requirements.txt (requirements, 2 components), 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

Exit code `0`.

### Example: Go module with replace directives

```
$ python -m depaudit audit examples/go.mod
depaudit 1.0.0: audited examples/go.mod (gomod, 7 components), 5 findings (critical 0, high 0, medium 4, low 1)

[MEDIUM] DEP-008 Duplicate dependency entry - examples/go.mod line 14 (github.com/stretchr/testify)
  Dependency github.com/stretchr/testify appears more than once in the manifest.
  Evidence: name=github.com/stretchr/testify; first_line=11; duplicate_line=14; first_version=v1.8.4; duplicate_version=v1.8.4
  Fix: Keep one entry with one exact version.
...
[MEDIUM] DEP-007 Local path in package manifest - examples/go.mod line 18 (github.com/acme/local-fork)
  Replace directive points module github.com/acme/local-fork to local path ../local-fork.
  Evidence: old=github.com/acme/local-fork; new=../local-fork; local=True
  Fix: Publish the package or reference a pinned remote version.
```

### Bundled examples

| File | Format | Components | Findings |
| --- | --- | --- | --- |
| `examples/messy-requirements.txt` | requirements | 11 | 10 (1 high, 6 medium, 3 low) |
| `examples/package.json` | npm | 11 | 14 (3 high, 10 medium, 1 low) |
| `examples/go.mod` | gomod | 7 | 5 (4 medium, 1 low) |
| `examples/cyclonedx.json` | CycloneDX SBOM | 8 | 6 (4 medium, 2 low) |
| `examples/clean-requirements.txt` | requirements | 2 | 0 |

### JSON output

```
$ python -m depaudit audit examples/package.json --format json
{
  "tool": "depaudit",
  "version": "1.0.0",
  "file": "examples/package.json",
  "format": "npm",
  "components": [
    {
      "name": "express",
      "version": null,
      "constraint": "^4.18.2",
      "ecosystem": "npm",
      "scope": "direct",
      "line": 0,
      "raw": "express: ^4.18.2",
      "url": null,
      "license": null,
      "license_status": "n/a"
    },
    ...
  ],
  "summary": {
    "total": 14,
    "critical": 0,
    "high": 3,
    "medium": 10,
    "low": 1
  },
  "findings": [
    {
      "rule_id": "DEP-002",
      "severity": "high",
      "file": "examples/package.json",
      "line": 0,
      "component": "left-pad",
      "title": "Wildcard or latest version",
      "detail": "Dependency left-pad accepts a wildcard or latest version: latest.",
      "remediation": "Replace the wildcard with an exact pinned version.",
      "evidence": {
        "name": "left-pad",
        "constraint": "latest"
      }
    },
    ...
  ]
}
```

Use `-o report.json` to write the report to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed, no finding at or above `--min-severity` (default `low`) |
| `1` | Audit completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing path, directory, invalid UTF-8, invalid JSON, invalid requirement, unknown format) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| DEP-001 | medium | unpinned dependency: requirements range (`>=`, `~=`, `!=`, `<`, comma list) or bare name, or npm range (`^`, `~`, `>=`, partial version) |
| DEP-002 | high | wildcard or latest version: `*`, `latest`, `x`/`X`, `1.x`, `==1.2.*`, `>=0` |
| DEP-003 | medium | missing version: empty npm value, `go.mod` require without a version, CycloneDX component without a version |
| DEP-004 | medium | git or URL dependency: `git+`, `git://`, `github:`, `gitlab:`, `bitbucket:`, `http(s)://`, direct `name @ url` references, archive URLs |
| DEP-005 | high | dependency URL that uses plain `http://` |
| DEP-006 | low | editable or local path requirement: `-e ./x`, `-e .`, `--editable=`, `./x`, `/x`, `~/x`, `file:` |
| DEP-007 | medium | local path in a manifest: npm `file:`/`link:`, `go.mod` replace to `./`, `../` or `/` |
| DEP-008 | medium | duplicate dependency entry (pip names normalized for case, `-`, `_` and `.`) |
| DEP-009 | medium | copyleft license in an SBOM component: GPL, AGPL, LGPL, EUPL, SSPL, EPL, CDDL, OSL, CPL or "General Public License" |
| DEP-010 | low | SBOM component with no license or only a placeholder (`NOASSERTION`, `NONE`, `UNKNOWN`, `n/a`) |
| DEP-011 | medium | package on the built-in deprecated/risky list: pycrypto, nose, distribute, django-nose, mock, node-uuid, request, left-pad, tslint, bower |
| DEP-012 | low | CycloneDX SBOM with no components |
| DEP-013 | low | manifest with more than 50 dependencies |
| DEP-014 | medium | `go.mod` replace directive that redirects a module to another remote module |
| DEP-015 | low | requirements file includes another file with `-r` or `-c`; this offline audit does not follow it |
| DEP-016 | low | pinned pre-release version: alpha, beta, rc, dev, preview, canary, nightly, snapshot or next |

Every finding carries the rule ID, severity, file, line (0 when the format has no line numbers), component, plain detail, evidence and a concrete fix. The rule catalog is printed by `python -m depaudit rules`.

## Project layout

```
depaudit/
  __init__.py    version
  __main__.py    python -m depaudit entry point
  models.py      Rule, Component, Manifest, Finding, AuditResult, DependencyError
  parsers.py     format auto-detection and parsers for pip, npm, go.mod and CycloneDX
  rules.py       rule catalog and component/manifest evaluation
  engine.py      load, audit, sort
  formats.py     text, JSON and rules renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (291 tests)
examples/        five sample manifests and SBOMs
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 291 tests and covers parsing of all four formats, auto-detection, every rule with positive and negative cases, duplicate normalization, license status handling, report rendering, CLI exit codes and thresholds, and I/O and parse error handling. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Offline only. depaudit does not query registries, vulnerability databases or license APIs; it does not check whether a pinned version has a known CVE.
- Requirements includes (`-r`, `-c`) are reported, not followed. Options such as `--index-url` and `--extra-index-url` are ignored.
- `requirements.txt` parsing is line based. Legacy `setup.py`, `Pipfile`, `poetry.lock`, `package-lock.json`, `yarn.lock` and `go.sum` are not parsed.
- `package.json` parsing accepts strict JSON only (no comments). `peerDependencies` are ignored. A plain `1.2` value is treated as a range, as npm does.
- `go.mod` parsing covers `module`, `go`, `toolchain`, `require`, `replace`, `exclude` and `retract`; `tool` directives and workspace files are out of scope.
- CycloneDX parsing reads `components` only (not nested component trees, `dependencies` or `metadata`). License detection is pattern based and is not legal advice. The deprecated package list is a small built-in heuristic.
- The dependency count threshold is fixed at 50.

## License

MIT. See [LICENSE](LICENSE).
