# context-eval

**Choose your coding agent on evidence, not vibes.**

Developers often pick one coding agent over another because it feels better. context-eval is an experimental Python tool that runs each setup on the same real bugs, lets a hidden test decide pass or fail, and shows what every attempt did and what it cost.

A **setup** is the agent program (OpenCode or Codex), the model and its settings, and any instructions you add, such as an `AGENTS.md` file or a skill.

[See a real run](docs/showcase/02-run-an-experiment-with-outputs.ipynb) · [Try it with no account](#get-started) · [Read before you plan to run it live](#not-a-good-fit-if)

## Why this

Compared with trying an agent on a task or two and going by feel:

- **The test decides.** You choose the test before the run, it is never given to the agent, and it runs in a separate sandbox (a temporary, isolated machine) with no network. No model grades another model.
- **The rule is fixed first.** How many passes, and how big a lead, a setup needs is written down before the first attempt. "No recommendation" is a normal answer.
- **Cost sits next to the result.** Each attempt records its tokens and an estimated cost at list prices, so you can see what a pass costs with each setup.
- **You can inspect everything it recorded.** Conversation, tool calls, code change and verdict. What could not be measured is reported as unknown.

## What it answers

Each example below is a recorded experiment on real bugs from the [marshmallow](https://github.com/marshmallow-code/marshmallow) Python library, with the model `gpt-6-luna`. Costs are estimates at published list prices, not bills.

**Does the agent program change how often a bug gets fixed?** OpenCode and Codex, two bugs, two attempts each:

| Setup | Passed |
|---|---|
| OpenCode | 4 of 4 |
| Codex | 4 of 4 |

The decision was **no recommendation**: both passed, so the pass-rate rule could not choose. All 8 attempts cost about $0.03. ([Saved run](docs/showcase/02-run-an-experiment-with-outputs.ipynb), steps 1 to 7.)

**Does adding a skill help, and does the agent use it?** OpenCode with and without a small bug-fixing skill, on the same two bugs:

| Setup | Passed | Opened the skill | Ran its script | Average input tokens | Average cost |
|---|---|---|---|---|---|
| Without skill | 4 of 4 | – | – | 58,537 | $0.0021 |
| With skill | 4 of 4 | 4 of 4 | 0 of 4 | 88,625 | $0.0030 |

The agent loaded the skill every time, never ran its script, and used more tokens for the same pass rate. One attempt stopped before grading because the privacy scan did not clear the agent's saved record; it was replaced once. ([Saved run](docs/showcase/02-run-an-experiment-with-outputs.ipynb), step 8.)

**What does a closer look at one bug show?** The [case study](docs/case-study-57/index.md) gives OpenCode and Codex five attempts each. Both passed 5 of 5; one OpenCode attempt has no usage record, so the page reports OpenCode's total cost as a gap.

These are small experiments that show how the tool works. They do not show which agent or skill is better in general, and none of them compares two models yet.

## Not a good fit if

- **You want to run your own live experiment today.** The live notebook starts its sandboxes from a prepared machine image in the maintainer's [Daytona](https://www.daytona.io/) account (Daytona is a cloud sandbox service). There is no published way to build that image yet, so the notebook is not in this repository. You can read the saved run and replay the case study.
- **You want a leaderboard or a ready answer about which tool is best.** context-eval compares setups on the tasks you give it.
- **Your tasks are not Python bug fixes like these.** Tasks are checked with `pytest`, only marshmallow bugs have been run, and nothing installs a task's own dependencies.
- **You need an agent other than OpenCode or Codex.** The live notebook supports only those two, at pinned versions.
- **You need a one-command tool or a finished service.** The live workflow is a notebook you run step by step, controlled from your own computer.
- **The agent must be cut off from the internet.** In the recorded runs only the grading sandbox was; the agent's sandbox could reach it. The bugs and their fixes are public, so an agent could have looked them up.

## Get started

This replays the published case study on your computer. It needs no account, key or money. You need Python 3.11 or newer and `git`.

In a terminal:

```sh
git clone https://github.com/roperi/context-eval.git
cd context-eval
python3 -m venv .venv
source .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -e ".[notebooks]"
jupyter lab notebooks/01-replay-case-study.ipynb
```

Jupyter opens in your browser. A **notebook** is a page of small code blocks ("cells") with their results. Click a cell and press Shift+Enter to run it, from the top down. You will see the task, every tool call an agent made, the code it changed, the verdict and the cost, and finally a check that rebuilds the published report from the raw files.

To see how a live experiment is defined, run and reported, read the [saved run with outputs](docs/showcase/02-run-an-experiment-with-outputs.ipynb) on GitHub. It needs nothing installed.

## Status

Early and experimental (version 0.1.0). Interfaces can change. Licensed under [MIT](LICENSE).

## More

- [Notebooks](docs/notebooks.md): what each replay step shows.
- [How a comparison works](docs/what-it-is.md): the parts of an experiment, and what works today.
