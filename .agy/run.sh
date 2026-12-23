#!/bin/bash
REPO=kasen NAME=kasen-38f8f48 SHA=38f8f487b9b2693381e800315fc0915d6cbfc4d8
export CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never CARGO_PROFILE_DEV_DEBUG=0 RUST_TEST_THREADS=4
rm -rf ~/out; mkdir -p ~/out; cd ~/cirnodom/$REPO || exit 1
# 把 ~/out 整个作为一个提交强推到结果分支；每份日志最多留末尾 4 MiB。
pub() { local d t c; d=$(mktemp -d); for f in ~/out/*; do tail -c 4194304 "$f" > "$d/$(basename "$f")"; done
  t=$(GIT_INDEX_FILE=~/pub.idx sh -c "rm -f ~/pub.idx; git --work-tree=$d add -A -f . && git write-tree")
  c=$(GIT_AUTHOR_NAME=cirnodom GIT_AUTHOR_EMAIL=cirnodom@users.noreply.github.com GIT_COMMITTER_NAME=cirnodom GIT_COMMITTER_EMAIL=cirnodom@users.noreply.github.com git commit-tree "$t" -m "results of $NAME")
  rm -rf "$d"; for i in 1 2 3 4 5; do timeout 120 git push -q -f origin "$c:refs/heads/tmp/agy-$NAME-result" >>~/pub.log 2>&1 && return 0; sleep 10; done; return 1; }
step() { local n=$1; shift; local s=$(date +%s); "$@" >~/out/$n.log 2>&1; local rc=$?; echo "$n rc=$rc secs=$(( $(date +%s)-s ))" >> ~/out/summary.txt; pub; return $rc; }
sums() { grep -h '^test result' ~/out/$1.log | awk -v p=$1 '{a+=$4;f+=$6} END {print p" passed="a" failed="f}' >> ~/out/summary.txt; grep -hE '^test .*FAILED|^error|^FAILED items|^  [a-z_]' ~/out/$1.log | head -40 >> ~/out/summary.txt; }
finish() { (dmesg 2>/dev/null || sudo -n dmesg) 2>/dev/null | grep -iE 'out of memory' | tail -3 >> ~/out/summary.txt; echo DONE >> ~/out/summary.txt; pub; echo "pub rc=$?" > ~/pub.rc; }
trap finish EXIT
{ echo "$REPO $SHA"; date; nproc; free -m; } > ~/out/machine.txt
git checkout -q --detach $SHA && [ "$(git rev-parse HEAD)" = $SHA ] || { echo "checkout failed" >> ~/out/summary.txt; exit 1; }
step toolchain rustup show
step check bash scripts/check.sh
sums check
grep -E '^FAILED|^all checks ok' ~/out/check.log >> ~/out/summary.txt
