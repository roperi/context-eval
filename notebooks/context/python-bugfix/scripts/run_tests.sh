#!/bin/sh
# Run the project's tests quietly and stop at the first failure.
# Usage, from the repository root:  sh run_tests.sh [test file or test id ...]
# With no arguments it runs every test.
exec python -m pytest -x -q --no-header -rf -p no:cacheprovider "$@"
