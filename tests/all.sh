#!/bin/zsh
# Every test suite, one after another, whatever an earlier one did; a summary at the end. About six minutes.
# Each suite's full output goes to a log in a temporary folder, named in the summary when the suite failed.
here=${0:A:h}; root=${here:h}; logs=$(mktemp -d -t srtbox-tests)
rc=0; summary=()
run() {  # name, command…
  local name=$1; shift
  print -n "$name… "
  ( cd $root && "$@" ) > $logs/$name.log 2>&1; local code=$?
  # Python: "Ran N tests" and OK/FAILED; node: "ℹ pass N" and "ℹ fail N".
  local ran=$(grep -E '^Ran [0-9]+ tests?' $logs/$name.log | tail -1 | awk '{print $2}')
  local pass=$(grep -E '^ℹ pass [0-9]+' $logs/$name.log | tail -1 | awk '{print $3}')
  local fail=$(grep -E '^ℹ fail [0-9]+' $logs/$name.log | tail -1 | awk '{print $3}')
  local line
  if (( code == 0 )); then
    line="$name ok (${ran:-$pass} tests)"
  else
    rc=1; line="$name FAILED${fail:+ ($fail of $(( pass + fail )))}: $logs/$name.log"
  fi
  print $line; summary+=$line
}
run backend $here/run.sh
run chats $here/run.sh $here/test_chats.py
run broker npm test
run pane $here/ui/check.sh
print "\n${(j:\n:)summary}"
(( rc == 0 )) && rm -rf $logs
exit $rc
