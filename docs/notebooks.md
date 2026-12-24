# Notebooks: see it step by step

Plain summary: a notebook is a document you run one cell at a time, seeing every input and output. The first
one, **01, replays a real recorded experiment** so you can see how context-eval works before you set up any
account. It needs no keys, no network and no money, and it reads only the evidence this repository already
publishes. A second notebook runs experiments live. It is not published yet, because it needs a sandbox image
that other accounts cannot build. You can read a
[saved run of it, with outputs](showcase/02-run-an-experiment-with-outputs.ipynb).

## Try the replay

From the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -e ".[notebooks]"
jupyter lab notebooks/01-replay-case-study.ipynb
```

Or open `notebooks/01-replay-case-study.ipynb` in VS Code and choose the Python you installed into as the
kernel. Run the cells top to bottom. The outputs are also saved in the file, so it reads on GitHub without
running anything.

## What each step shows

| Step | You see |
|---|---|
| 0. The big picture | where the work ran, as the case study actually ran it |
| 1. The question and the setups | what was compared, in the published page's words |
| 2. The task | the real bug, the exact brief the agents received, the hidden test that judges |
| 3. The sandboxes | what is recorded about the agent's and the grader's environment, and what is not |
| 4. The agent at work | every tool call and what came back, then single calls in full |
| 5. The change it made | the patch, and which files it touched |
| 6. Grading | the no-network check on the grader and the verdict |
| 7. Tokens and cost | tokens by class, price table, list-price equivalent (never a bill) |
| 8. The honest record | observed, requested, not enforced, unknown; and the attempt that lost its records |
| 9. All the attempts | every counted attempt, the totals, and the attempts that were not counted |
| 10. Check it yourself | rebuilds the published report from the raw files and compares every value |

Every number is read from the [published case study](case-study-57/index.md) bundle. A value the bundle does
not record, for example the sandbox image or its size limits, is printed as "not recorded in the bundle"
rather than guessed. The experiment is one task with a handful of attempts per setup, so it supports no
general claim about either tool.

## The step library

The notebook calls only `context_eval.walkthrough`, a small library that turns an evidence folder (a bundle
manifest plus per-attempt files) into readable steps. The replay is just the published folder opened with
`open_replay()`.
