#!/bin/zsh
# Runs the plugin tests on the installed Hermes code with a throwaway HERMES_HOME.
here=${0:A:h}; R=~/.hermes/hermes-agent
# The newest complete environment: Hermes may be building a newer one right now.
SP=$(for d in $(ls -td ~/.hermes/installs/*/environments/*/venv/lib/python3.*/site-packages); do [[ -d $d/ruamel ]] && { echo $d; break }; done)
PY=$(ls -td ~/.hermes/tools/python-3.*/bin/python3 | head -1)
export HERMES_HOME=$(mktemp -d -t srtbox-home) PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$R:$SP SRTBOX_TEST_ROOT=${here:h}
cd $R && $PY "${1:-$here/test_backend.py}" "${@:2}"; rc=$?
if [[ $HERMES_HOME == *srtbox-home* ]]; then
  # A server a test started in the background, which the test did not stop, names this run's folder in its command.
  pkill -f -- "$HERMES_HOME" 2>/dev/null; sleep 0.5; pkill -9 -f -- "$HERMES_HOME" 2>/dev/null
  rm -rf "$HERMES_HOME"
fi
exit $rc
