# Truthful usage report

Every value below comes from the report JSON and the native evidence it names. A missing value is shown as a gap, never as zero. Cost is a list-price equivalent from a dated price table, not a bill and not a quota debit.

## Profiles

| Profile | Attempts | Pass | Fail | Incomplete | Agent s | Verification s | Input incl. | Cache read | Cache write | Output incl. | Reasoning | Cost | Missing | Partial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| codex · gpt-6-luna · openai-native | 5 | 5 | 0 | 0 | 113.346 | 10.818 | 394,978 | 326,038 | 68,844 | 5,531 | 2,601 | $0.014641 | none | no |
| opencode · gpt-6-luna · opencode-go | 5 | 5 | 0 | 0 | 106.542 | 11.318 | 222,673 | 190,157 | 32,402 | 2,709 | 804 | gap: at least one attempt has no known cost | input_total=1, output_total=1, cache_read=1, cache_write=1, reasoning=1, cost=1, usage=1 | yes |

## Attempts

| Attempt | Profile | Verified | Cause | Agent s | Verification s | Input incl. | Cache read | Cache write | Output incl. | Reasoning | Coverage | Cost | Evidence |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| c2-cx-1 | codex · gpt-6-luna · openai-native | pass | — | 19.287 | 2.035 | 86,498 | 72,822 | 13,655 | 991 | 421 | complete-session | $0.002933 | [transcript](bundle/attempts/c2-cx-1/transcript.json) / [patch](bundle/attempts/c2-cx-1/candidate.patch) / [verifier](bundle/attempts/c2-cx-1/verifier.json) / [readable](bundle/attempts/c2-cx-1/transcript.md) |
| c2-cx-2 | codex · gpt-6-luna · openai-native | pass | — | 21.519 | 2.022 | 86,761 | 72,752 | 13,988 | 1,257 | 651 | complete-session | $0.003107 | [transcript](bundle/attempts/c2-cx-2/transcript.json) / [patch](bundle/attempts/c2-cx-2/candidate.patch) / [verifier](bundle/attempts/c2-cx-2/verifier.json) / [readable](bundle/attempts/c2-cx-2/transcript.md) |
| c2-cx-3 | codex · gpt-6-luna · openai-native | pass | — | 32.462 | 2.256 | 87,609 | 73,451 | 14,137 | 1,112 | 439 | complete-session | $0.003060 | [transcript](bundle/attempts/c2-cx-3/transcript.json) / [patch](bundle/attempts/c2-cx-3/candidate.patch) / [verifier](bundle/attempts/c2-cx-3/verifier.json) / [readable](bundle/attempts/c2-cx-3/transcript.md) |
| c2-cx-4 | codex · gpt-6-luna · openai-native | pass | — | 21.095 | 2.357 | 73,821 | 60,114 | 13,689 | 1,197 | 598 | complete-session | $0.002913 | [transcript](bundle/attempts/c2-cx-4/transcript.json) / [patch](bundle/attempts/c2-cx-4/candidate.patch) / [verifier](bundle/attempts/c2-cx-4/verifier.json) / [readable](bundle/attempts/c2-cx-4/transcript.md) |
| c2-cx-7 | codex · gpt-6-luna · openai-native | pass | — | 18.983 | 2.148 | 60,289 | 46,899 | 13,375 | 974 | 492 | complete-session | $0.002629 | [transcript](bundle/attempts/c2-cx-7/transcript.json) / [patch](bundle/attempts/c2-cx-7/candidate.patch) / [verifier](bundle/attempts/c2-cx-7/verifier.json) / [readable](bundle/attempts/c2-cx-7/transcript.md) |
| c2-oc-1 | opencode · gpt-6-luna · opencode-go | pass | — | 21.579 | 2.273 | 54,078 | 47,045 | 7,003 | 560 | 150 | complete-session | $0.001664 | [transcript](bundle/attempts/c2-oc-1/transcript.json) / [patch](bundle/attempts/c2-oc-1/candidate.patch) / [verifier](bundle/attempts/c2-oc-1/verifier.json) / [readable](bundle/attempts/c2-oc-1/transcript.md) |
| c2-oc-2 | opencode · gpt-6-luna · opencode-go | pass | — | 19.663 | 2.341 | 43,055 | 35,078 | 7,956 | 841 | 298 | complete-session | $0.001808 | [transcript](bundle/attempts/c2-oc-2/transcript.json) / [patch](bundle/attempts/c2-oc-2/candidate.patch) / [verifier](bundle/attempts/c2-oc-2/verifier.json) / [readable](bundle/attempts/c2-oc-2/transcript.md) |
| c2-oc-3 | opencode · gpt-6-luna · opencode-go | pass | — | 21.211 | 2.303 | 62,534 | 52,600 | 9,904 | 618 | 148 | complete-session | $0.002126 | [transcript](bundle/attempts/c2-oc-3/transcript.json) / [patch](bundle/attempts/c2-oc-3/candidate.patch) / [verifier](bundle/attempts/c2-oc-3/verifier.json) / [readable](bundle/attempts/c2-oc-3/transcript.md) |
| c2-oc-4 | opencode · gpt-6-luna · opencode-go | pass | — | 23.644 | 2.265 | 63,006 | 55,434 | 7,539 | 690 | 208 | complete-session | $0.001883 | [transcript](bundle/attempts/c2-oc-4/transcript.json) / [patch](bundle/attempts/c2-oc-4/candidate.patch) / [verifier](bundle/attempts/c2-oc-4/verifier.json) / [readable](bundle/attempts/c2-oc-4/transcript.md) |
| c2-oc-5 | opencode · gpt-6-luna · opencode-go | pass | native-unsafe, native-evidence-incomplete, native-evidence-incomplete, retention-unacknowledged | 20.445 | 2.136 | — | — | — | — | — | unavailable | gap: no observed usage | [transcript](bundle/attempts/c2-oc-5/transcript.json) / [patch](bundle/attempts/c2-oc-5/candidate.patch) / [verifier](bundle/attempts/c2-oc-5/verifier.json) / [readable](bundle/attempts/c2-oc-5/transcript.md) |

## Behavior

Counts use each harness's own tool names and are not comparable across harnesses. An attempt with no retained native log is unknown, never zero.

| Profile | Attempts with stats | Unknown | Turns | Tool calls | Calls by tool |
| --- | ---: | --- | ---: | ---: | --- |
| codex · gpt-6-luna · openai-native | 5 | none | 5 | 27 | exec 27 (inside exec: apply_patch 5, exec_command 22) |
| opencode · gpt-6-luna · opencode-go | 4 | c2-oc-5 | 4 | 39 | glob 11, grep 7, patch 4, read 9, shell 8 |

## Runs and routes

- `codex · gpt-6-luna · openai-native` — 5 attempt(s). The harness, model and provider are those recorded in the evidence; retained runs keep their recorded settings and are not relabelled.
- `opencode · gpt-6-luna · opencode-go` — 5 attempt(s). The harness, model and provider are those recorded in the evidence; retained runs keep their recorded settings and are not relabelled.

## Notes

- Each file is a redacted derivative. provenance.json records the sha256 of the private original it came from.
- Costs in the report are dated list-price equivalents, not bills.

## Basis and gaps

- opencode basis: `opencode-console-2026-10-29.json`, captured 2026-10-29, kind `list-price-equivalent`, version `opencode-console-2026-10-29`. OpenCode pay-as-you-go list price. A Go subscription does not bill these amounts; any cost computed from it is a list-price equivalent, not what was billed.
- openai basis: `openai-2026-10-30.json`, captured 2026-10-30, kind `api-list-price`, version `openai-api-pricing-2026-10-30`. Published OpenAI API list price. A native Codex run on the OpenAI key is billed at these rates; a subscription route never is.
- Gap: c2-oc-5: cost — no observed usage
- Gap: c2-oc-5: usage — unavailable (The controller discarded the OpenCode native database after the native credential scan matched, before the A1 retention repair. No native transcript or usage survives for this attempt.)

Input totals include cache read and cache write; output totals include reasoning. Cache and reasoning rows are partitions already included in those totals, not extra tokens. A cost with a gap cannot rank or break a tie.
