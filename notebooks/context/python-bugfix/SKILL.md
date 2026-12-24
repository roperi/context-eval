---
name: python-bugfix
description: A careful routine for fixing a bug in a Python project that has tests. Use it when asked to fix a bug, a wrong result or a failing test in Python code, before editing anything.
---

# Fixing a bug in a Python project

A short routine a team might keep for any Python repository. It knows nothing about a particular
project; it only keeps the order of the work sound.

## Steps

1. **Reproduce it before you change anything.** Run the test that shows the problem, or write a
   short script that shows the wrong result. If you cannot make it fail, you do not understand
   it yet.
2. **Read the code the failure points at**, not the whole project. Find the smallest place where the
   behaviour is decided.
3. **Make the smallest change that fixes the cause**, not the symptom. Do not reformat, rename or tidy
   code you do not need to touch.
4. **Run the targeted tests again**, then the tests that sit next to the code you changed (the same
   test file or module). A fix that breaks a neighbour is not finished.
5. **Say what you changed and why** in a few sentences, and name anything you could not check.

## The helper script

`scripts/run_tests.sh` in this skill's folder (the folder that holds this file) runs the tests quietly
and stops at the first failure, which keeps the output short. Run it from the repository root, with
the test files or test ids you want, using `sh`:

```
sh <this skill's folder>/scripts/run_tests.sh tests/test_something.py
sh <this skill's folder>/scripts/run_tests.sh tests/test_something.py::test_name
```

With no arguments it runs the whole test suite.
