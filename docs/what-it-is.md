# How a comparison works

context-eval compares **setups** on the same tasks. A setup is the agent program (also called a harness), the model and its settings, and any instructions you add, such as an `AGENTS.md` file or a skill. The [repository README](../README.md) shows results from recorded runs.

## What you decide before running

| Input | What it means |
|---|---|
| Question | What the result should help you choose. |
| Tasks | A starting version of the code, a brief saying what is wrong or wanted, and which files may change. |
| Checks | A hidden test that is never given to the agent, plus existing tests that must keep passing. A check proves only what it tests. |
| Setups | What differs between them. Keep everything else the same if you want to know the effect of one change. |
| Limits and rule | Attempts per setup, a spending cap, and how many passes and how big a lead a recommendation needs. |

A task does not need a private repository or a closed pull request: a fix in a public repository works too. Keep the known solution out of what the agent receives.

## What happens

1. **Declare.** Setups, tasks, limits and the decision rule are written down and frozen.
2. **Check the tasks.** The hidden test must fail on the starting code and pass with the known fix.
3. **Attempt.** An attempt is one setup doing one task once, in a fresh sandbox (a temporary, isolated machine).
4. **Verify.** The change is tested in a second sandbox with no network. No model judges it.
5. **Report.** Passes, time, tokens, estimated cost, conversations and patches. Anything not measured is reported as unknown.
6. **Decide.** The rule gives a recommendation or none. You choose whether to adopt it.

## Task brief and system instructions

The **brief** is the message you write, and each setup receives the same one. Each agent program also has its own **system instructions**, which differ between programs and which you may not see in full. A comparison of two programs therefore compares complete setups, not the model alone.

## Intended modes and current capabilities

| Capability | Today |
|---|---|
| Replay of a recorded experiment | Available in [notebook 01](notebooks.md), with no account. |
| Your own live experiment | Not yet. The live notebook needs a sandbox image held in the maintainer's Daytona account, and there is no published way to build it. You can read a [saved run](showcase/02-run-an-experiment-with-outputs.ipynb). |
| Agent programs in the notebook | OpenCode and Codex, at pinned versions. |
| Tasks | Built from a fix commit and checked with `pytest`. Only marshmallow bugs have been run, and there is no step that installs a task's own dependencies. |
| Added context | An `AGENTS.md`-style file or a skill. The only recorded live use is a skill with OpenCode. |
| Sandboxing | The grading sandbox has no network. In the recorded runs, the agent's sandbox could reach the internet. |
| Cost | An estimate from published list prices, not a bill or a subscription allowance. |
| One command without a notebook | Not available. |
| `context-eval-reference` command | An older runner, bound to four marshmallow tasks and two profiles. Not recommended: its live path does not isolate the agent. |

A handful of attempts shows how the tool works. It does not show which setup is better in general.
