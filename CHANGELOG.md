# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- A notebook that replays the published case study with no account.
- A library that builds tasks, runs an experiment live and reports it. The notebook that drives it is not
  published yet, because it needs a sandbox image other accounts cannot build.
- Attempts that run in parallel within the account's capacity and a spending cap.
- Context packages (an instructions file or a skill) as a setup difference, with skill use in the report.
- A saved run of the live notebook with outputs, and a case study comparing OpenCode and Codex.
- Readable transcripts, tool outputs and behaviour counts for each attempt, with secrets redacted.
- A check that refuses, before any spend, a Daytona key that cannot create and delete sandboxes.

### Changed

- The README describes what works today and its limits, and the documentation is cut to what a newcomer needs.

## [0.1.0] — 2026-10-31

- First public export of context-eval: the Python foundation, harness adapters,
  benchmark-pack boundary, deterministic verification, the reference-evaluation
  decision flow and the selected public test suite.
