# One real bug, two harnesses: a five-attempt case study

Plain summary: this page reports one historical marshmallow bug fixed by two coding harnesses, five attempts each, on the same model and the same sealed verifier. The result is descriptive for this task only. It is not a general recommendation.

## The question

The same model, the same one-turn task, the same sandbox image and the same sealed test: does a harness pass more often, take longer, or spend more? The routes differ, and the page keeps that difference visible.

## The task

`marshmallow-pr-2902` is a real upstream marshmallow bug fix from PR 2902. The task starts at base revision `252090c7c707166cf4fcfcdc73eb4376b7bbc4b7`; the known-good solution is `024b5d09e9f026f0f96d220e243be69346687ce0`. The agent receives the base tree and a user-style bug report. It never receives the solution test or the patch.

The sealed verifier runs the solution revision's test module from the selector `tests/test_deserialization.py::TestFieldDeserialization::test_enum_field_by_symbol_rejects_non_member_attributes` plus the nearby enum checks `tests/test_deserialization.py::TestFieldDeserialization::test_enum_field_by_symbol_deserialization` and `tests/test_deserialization.py::TestFieldDeserialization::test_enum_field_by_symbol_invalid_value`. These are the retained by-symbol tests in the module the upstream fix touched.

## Method

- Model: `gpt-6-luna`, medium reasoning, one turn, the same brief.
- Harnesses: OpenCode 2.0.26 and Codex 0.164.0.
- Routes: OpenCode through OpenCode Go; Codex through native OpenAI. The page says they differ; it does not treat them as the same route.
- Sandboxes: Daytona, one workload and one verifier sandbox per attempt.
- Verifier: a separate sandbox applies the complete patch and runs the sealed pytest module. The agent never sees it.
- Inclusion: every attempt that reached the model counts. An attempt lost to infrastructure before the first model request is listed as excluded with its cause and replaced once.
- Price: dated list prices are used as **list-price equivalents**, never as a bill or a quota debit.
- Brief: the first turn carries the committed brief verbatim, identically for both harnesses; each native transcript contains it.

Campaign 1 was discarded because the brief was not delivered to either agent; every result on this page is campaign 2.

## Per-attempt results

| Attempt | Harness | Verdict | Qualified | Secondary (not a pass) | Note | Agent s | Verification s | Input incl. | Output incl. | Cost | Evidence |
| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| c2-cx-1 | codex | pass | yes | — | — | 19.287 | 2.035 | 86,498 | 991 | $0.002933 | [transcript](bundle/attempts/c2-cx-1/transcript.json) / [patch](bundle/attempts/c2-cx-1/candidate.patch) / [verdict](bundle/attempts/c2-cx-1/verifier.json) / [readable page](bundle/attempts/c2-cx-1/transcript.md) |
| c2-cx-2 | codex | pass | yes | — | — | 21.519 | 2.022 | 86,761 | 1,257 | $0.003107 | [transcript](bundle/attempts/c2-cx-2/transcript.json) / [patch](bundle/attempts/c2-cx-2/candidate.patch) / [verdict](bundle/attempts/c2-cx-2/verifier.json) / [readable page](bundle/attempts/c2-cx-2/transcript.md) |
| c2-cx-3 | codex | pass | yes | — | — | 32.462 | 2.256 | 87,609 | 1,112 | $0.003060 | [transcript](bundle/attempts/c2-cx-3/transcript.json) / [patch](bundle/attempts/c2-cx-3/candidate.patch) / [verdict](bundle/attempts/c2-cx-3/verifier.json) / [readable page](bundle/attempts/c2-cx-3/transcript.md) |
| c2-cx-4 | codex | pass | yes | — | — | 21.095 | 2.357 | 73,821 | 1,197 | $0.002913 | [transcript](bundle/attempts/c2-cx-4/transcript.json) / [patch](bundle/attempts/c2-cx-4/candidate.patch) / [verdict](bundle/attempts/c2-cx-4/verifier.json) / [readable page](bundle/attempts/c2-cx-4/transcript.md) |
| c2-cx-7 | codex | pass | yes | — | — | 18.983 | 2.148 | 60,289 | 974 | $0.002629 | [transcript](bundle/attempts/c2-cx-7/transcript.json) / [patch](bundle/attempts/c2-cx-7/candidate.patch) / [verdict](bundle/attempts/c2-cx-7/verifier.json) / [readable page](bundle/attempts/c2-cx-7/transcript.md) |
| c2-oc-1 | opencode | pass | yes | — | — | 21.579 | 2.273 | 54,078 | 560 | $0.001664 | [transcript](bundle/attempts/c2-oc-1/transcript.json) / [patch](bundle/attempts/c2-oc-1/candidate.patch) / [verdict](bundle/attempts/c2-oc-1/verifier.json) / [readable page](bundle/attempts/c2-oc-1/transcript.md) |
| c2-oc-2 | opencode | pass | yes | — | — | 19.663 | 2.341 | 43,055 | 841 | $0.001808 | [transcript](bundle/attempts/c2-oc-2/transcript.json) / [patch](bundle/attempts/c2-oc-2/candidate.patch) / [verdict](bundle/attempts/c2-oc-2/verifier.json) / [readable page](bundle/attempts/c2-oc-2/transcript.md) |
| c2-oc-3 | opencode | pass | yes | — | — | 21.211 | 2.303 | 62,534 | 618 | $0.002126 | [transcript](bundle/attempts/c2-oc-3/transcript.json) / [patch](bundle/attempts/c2-oc-3/candidate.patch) / [verdict](bundle/attempts/c2-oc-3/verifier.json) / [readable page](bundle/attempts/c2-oc-3/transcript.md) |
| c2-oc-4 | opencode | pass | yes | — | — | 23.644 | 2.265 | 63,006 | 690 | $0.001883 | [transcript](bundle/attempts/c2-oc-4/transcript.json) / [patch](bundle/attempts/c2-oc-4/candidate.patch) / [verdict](bundle/attempts/c2-oc-4/verifier.json) / [readable page](bundle/attempts/c2-oc-4/transcript.md) |
| c2-oc-5 | opencode | pass | no | — | native absent: credential-shaped scan match; usage unavailable | 20.445 | 2.136 | — | — | gap | [transcript](bundle/attempts/c2-oc-5/transcript.json) / [patch](bundle/attempts/c2-oc-5/candidate.patch) / [verdict](bundle/attempts/c2-oc-5/verifier.json) / [readable page](bundle/attempts/c2-oc-5/transcript.md) |

Transcripts: 9 real transcripts + 1 named absence (c2-oc-5).

## Per-setup totals

| Setup | Attempts | Pass | Qualified pass | Fail | Incomplete | Input incl. | Output incl. | Cost | Partial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| codex · gpt-6-luna · openai-native | 5 | 5 | 5 | 0 | 0 | 394,978 | 5,531 | $0.014641 | no |
| opencode · gpt-6-luna · opencode-go | 5 | 5 | 4 | 0 | 0 | 222,673 | 2,709 | gap | yes |

## How each agent worked

Each attempt has a readable page (linked in the table above) with the brief, every tool call with the output the agent saw, the code change and the sealed-test decision. The counts below come from those pages.

**Do not compare tool counts across the two setups.** OpenCode and Codex name and group tools differently. OpenCode reports each call by its own tool name. Codex wraps its shell and patch calls in one generic `exec` call; the numbers in brackets are the tools parsed out of those scripts. A turn is a user message other than the Codex `environment_context` note, which Codex adds before the brief and which is not counted as a turn.

| Setup | Attempts with stats | Unknown | Turns | Tool calls | Calls by tool |
| --- | ---: | --- | ---: | ---: | --- |
| codex · gpt-6-luna · openai-native | 5 | none | 5 | 27 | `exec` 27 [inside `exec`: `apply_patch` 5, `exec_command` 22] |
| opencode · gpt-6-luna · opencode-go | 4 | c2-oc-5 | 4 | 39 | `glob` 11, `grep` 7, `patch` 4, `read` 9, `shell` 8 |

Unknown is not zero: `c2-oc-5` has no native transcript, so its behavior is not counted and the totals for its setup cover the other attempts only.

## What the agents started from

Every published attempt started from the same prepared task tree: the minimal runtime tree (38 files), tree digest `3d869ef8675638a1288d10f98000b478904229d152638ceab8427be205b60ac1`. It contains minimal runtime tree: src/, tests/, pyproject.toml, LICENSE, README.rst, CHANGELOG.rst; docs/examples omitted because they are not needed to reproduce the bug or run the visible tests.

The prepared-task record and the #57 validation record state that every campaign request carried this tree's 38 task files. The per-attempt envelopes do not carry the tree digest, so the tie from attempt to tree is that campaign record, not a per-attempt hash.

A full source tree (106 files) was also prepared and checked. Prepared and checked, not used by any published attempt.

## What the data says

Counted results: codex · gpt-6-luna · openai-native 5/5 pass (5 qualified); opencode · gpt-6-luna · opencode-go 5/5 pass (4 qualified). These are the per-setup totals in the table above, read from the report JSON. Five attempts on one task do not support a general recommendation about either harness; the result is stated for this task only. Token totals are partial for opencode · gpt-6-luna · opencode-go: an attempt with no retained native artifact has unavailable usage, which is not treated as zero.

## Excluded, rejected and run-in-error attempts

These attempts are listed with their cause and are not counted in the per-setup totals. `c2-oc-5` is counted, not excluded; its history is the native absence in the per-attempt table above.

| Attempt | Harness | Status | Verdict | Cause | Detail |
| --- | --- | --- | --- | --- | --- |
| c2-oc-6 | opencode | rejected | — | controller-quota-headroom | Rejected before the first model request: aggregate storage reservation exceeded the project quota. Not counted; the OpenCode fifth counted attempt is c2-oc-5 under the owner decision. |
| c2-cx-5 | codex | rejected | — | controller-quota-headroom | Rejected before the first model request: aggregate storage reservation exceeded the project quota. Replaced once by c2-cx-7. |
| c2-cx-6 | codex | rejected | — | controller-quota-headroom | Rejected before the first model request: aggregate storage reservation exceeded the project quota. Replaced once by c2-cx-7. |
| c2-oc-7 | opencode | completed | success | run-in-error | Run in error after the coordinator found the D4 inclusion defect. It is not counted; the OpenCode fifth counted attempt is c2-oc-5. |

## Limits

- One task and five attempts per setup: no general recommendation follows.
- `c2-oc-5` is OpenCode's fifth counted attempt: a sealed pass, unqualified, with usage unavailable. Its native database matched the credential-shaped `sk-…` scan rule; the controller treated it as a real credential and discarded the artifact before the A1 retention repair. The OpenCode token totals are therefore partial and never treat the missing usage as zero.
- The routes differ (OpenCode Go versus native OpenAI), and the page keeps that difference visible.
- Costs are dated list-price equivalents, not bills and not subscription debits.
- A reader cannot rerun the live attempts without accounts and credentials. The replay command rebuilds the numbers from the committed bundle only.
- Workload egress was observed `open`: the agents could reach the network during their attempts. The page does not claim network isolation for the workload.
- Each attempt page states what its verifier's network probe recorded. A probe result of `blocked` is the *successful* outcome: the verifier had no network, as intended, and the page labels it "network blocked as expected". The probe's raw error text (for example `Network is unreachable`) is kept only as diagnostic detail. This describes the verifier, not the agent's workload.
- A secondary diagnostic is reported only for a protected-path rejection and asks whether the source change alone would pass the sealed check. It is never counted as a pass and never changes a verdict or total.

## Rebuild the numbers

From the public tree, with no network and no credentials:

```sh
context-eval-usage-report \
  --manifest docs/case-study-57/bundle/manifest.json \
  --out docs/case-study-57/replay
```

Every verdict, duration, token count and cost in `replay/report.json` equals the committed report for this task. The evidence links inside the replay report are relative to the output directory you choose with `--out`, so their text differs when the output is elsewhere; the numbers do not.
