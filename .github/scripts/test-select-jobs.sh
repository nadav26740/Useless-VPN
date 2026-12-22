#!/usr/bin/env bash
# Checks select-jobs.sh: its rules, and the commit it compares with (in a new repository, with a
# stand-in for gh). Needs only git. CI runs it before it trusts the selection.
set -euo pipefail
SELECT=$(realpath "$(dirname "$0")/select-jobs.sh")
ALL='jobs=["test","post-quantum","root","compat","tidy","release-build","docker"]'
FAILED=0

same() {
	if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1: got $2, expected $3"; FAILED=1; fi
}
rule() { # <workflow> <expected> <file...>
	local workflow=$1 expected=$2
	shift 2
	same "$workflow: $*" "$(printf '%s\n' "$@" | "$SELECT" --files "$workflow" 2>/dev/null)" "$expected"
}

rule ci.yml 'jobs=[]' README.md SRD/TODO.md docs/docker.md tests/load/README.md
rule ci.yml 'jobs=["docker"]' Dockerfile docs/docker.md
rule ci.yml 'jobs=["root","compat"]' tests/e2e/lib.sh
rule ci.yml 'jobs=["test","post-quantum","root","release-build"]' tests/unit/common/test_ini.cpp
rule ci.yml 'jobs=["compat","tidy"]' .clang-tidy tests/compat/build_old.sh
rule ci.yml "$ALL" cli/vpnctl/main.cpp
rule fuzz.yml 'jobs=[]' cli/vpnctl/main.cpp Dockerfile tests/unit/common/test_ini.cpp
for file in common/src/framing.cpp client/src/main.cpp CMakeLists.txt cmake/VpnTargets.cmake \
	tests/CMakeLists.txt tests/test_util.hpp tests/compat/compat_client.cpp something/new; do
	rule ci.yml "$ALL" "$file"
	rule fuzz.yml 'jobs=["fuzz"]' "$file"
done
rule ci.yml "$ALL" .github/scripts/select-jobs.sh
rule fuzz.yml 'jobs=["fuzz"]' .github/scripts/select-jobs.sh

D=$(mktemp -d)
trap 'rm -rf -- "$D"' EXIT
mkdir "$D/bin" "$D/repo"
printf '#!/bin/sh\n[ -f "%s/green" ] || exit 1\ncat "%s/green"\n' "$D" "$D" >"$D/bin/gh"
chmod +x "$D/bin/gh"
cd "$D/repo"
git init -q
save() { # <file>: changes it, commits, and prints the commit
	mkdir -p "$(dirname "$1")"
	echo x >>"$1"
	git add -A
	git -c user.name=t -c user.email=t@invalid -c commit.gpgsign=false commit -qm "$1"
	git rev-parse HEAD
}
selected() { PATH="$D/bin:$PATH" GITHUB_EVENT_NAME=$1 "$SELECT" ci.yml 2>/dev/null; }

first=$(save common/a.cpp)
code=$(save server/b.cpp)
docs=$(save docs/c.md)
same "gh fails: everything" "$(selected push)" "$ALL"
: >"$D/green"
same "no green run: everything" "$(selected push)" "$ALL"
echo 1234567890123456789012345678901234567890 >"$D/green"
same "a green commit of another history: everything" "$(selected push)" "$ALL"
echo "$code" >"$D/green"
same "docs after a green run: nothing" "$(selected push)" 'jobs=[]'
same "a pull request: everything" "$(selected pull_request)" "$ALL"
echo "$first" >"$D/green"
same "docs after code that failed: everything" "$(selected push)" "$ALL"
echo "$docs" >"$D/green"
git mv server/b.cpp docs/b.md
save docs/c.md >/dev/null
same "code moved into the docs: everything" "$(selected push)" "$ALL"

[ 0 -eq "$FAILED" ] || { echo "FAILED"; exit 1; }
echo "passed"
