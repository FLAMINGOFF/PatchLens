# Author and test a rule

A PatchLens rule checks evidence already recorded in a local function comparison. In this example, a review rule flags a new call to the `EnabledMode` helper in a synthetic program. The fixture is SQL exported from a program built by this repository, and the test runs offline without an analysis backend. [Synthetic fixture source](../../../testdata/synth/cases/feature-flag.c)

## Prepare a test directory

Run the following in a POSIX shell from the PatchLens checkout after [installation](./installation.md). All new files go into a temporary project. The rule test command resolves its fixture and case paths from that project.

```sh
work=$(mktemp -d)
mkdir -p "$work/rules" "$work/testdata/fixtures" \
  "$work/tests/rules/mode-call/pos" "$work/tests/rules/mode-call/neg"
cp testdata/fixtures/rules/feature-flag-old.sql \
  "$work/testdata/fixtures/previous.sql"
cp testdata/fixtures/rules/feature-flag-new.sql \
  "$work/testdata/fixtures/updated.sql"
```

## Write the rule

```sh
cat > "$work/rules/mode-call.yaml" <<'YAML'
id: example.mode-call
title:
  en: New call to EnabledMode
  zh-CN: 新增对 EnabledMode 的调用
cwe: []
weight: 0.2
when:
  calls_added: [EnabledMode]
evidence: [calls_added]
tests:
  positive: tests/rules/mode-call/pos
  negative: tests/rules/mode-call/neg
YAML
```

Use a unique `id` and a finite `weight` from 0 to 1. The weight contributes to review ranking when the rule matches. This example leaves `cwe` empty because it tracks a routine behavior change. [Rule schema](../../../schemas/rule-v0.schema.json)

Every predicate in `when` must match. An optional `unless` vetoes the result if any of its predicates match. The `calls_added` predicate accepts a list of case-sensitive glob patterns and checks added targets against them. The rule above uses a literal name. The `evidence` list selects the details to retain with a hit. YAML errors identify the file and line, including unknown keys and duplicate keys. [Rule loader](../../../python/patchlens/rules/loader.py)

## Run a positive and a negative case

The positive case looks for an added call in `patchlens_case`. The negative case reverses the same pair, so the call is removed. The runner selects the named function from the comparison and checks whether the rule result equals `expect`. Each case uses a `case.yaml` file, with its PLX or SQL fixture paths under the project's `testdata/fixtures` directory. [Case schema](../../../schemas/rule-case-v0.schema.json)

```sh
cat > "$work/tests/rules/mode-call/pos/case.yaml" <<'YAML'
old: testdata/fixtures/previous.sql
new: testdata/fixtures/updated.sql
function: patchlens_case
expect: true
YAML
cat > "$work/tests/rules/mode-call/neg/case.yaml" <<'YAML'
old: testdata/fixtures/updated.sql
new: testdata/fixtures/previous.sql
function: patchlens_case
expect: false
YAML

uv run --locked --no-sync patchlens rules test example.mode-call \
  --rules-dir "$work/rules" --project-root "$work"
```

Expect one rule, two passed cases, and zero failures. Add `--json` for the versioned test result. The command exits with code 5 for a failed expectation or invalid rule or case YAML. When supplied, `--rules-dir` selects the rules for the run in place of the built-ins. Run `patchlens rules test` from the checkout to test the built-ins. [Test result schema](../../../schemas/rules-test-v1.schema.json)
