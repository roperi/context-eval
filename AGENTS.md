# AGENTS.md

Repository index for AI coding agents.

## Repo map

```
context-eval/
├── README.md                     public landing page (generated from a template)
├── AGENTS.md                     this file
├── LICENSE                       MIT
├── CHANGELOG.md                  public changelog, starting at 0.1.0
├── .github/workflows/ci.yml      lint and public tests
├── notebooks/
│   ├── 01-replay-case-study.ipynb    replay of the case study, no account needed
│   └── context/                      the skill used in the saved run
├── docs/
│   ├── what-it-is.md             how a comparison works, and today's limits
│   ├── notebooks.md              what each replay step shows
│   ├── showcase/                 a saved live run, with outputs
│   └── case-study-57/            two-harness case study and its evidence
├── src/context_eval/             the Python package
│   ├── live/                     the library the live notebook calls
│   └── walkthrough/              the library notebook 01 calls
├── tests/                        the selected public test suite
└── pyproject.toml
```

## Working rules

- Treat this repo as the public home of the `context-eval` product.
- Do not re-center architecture around any single benchmark family.
- Keep benchmark-pack concerns out of the framework core unless the boundary is
  explicitly part of the task.
- Public pages distinguish fixture evidence from live observations and label
  shipped vs planned capability; source-only material (raw run bundles,
  maintainer records, session artifacts) is never part of this repository.
