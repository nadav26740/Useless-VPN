#!/usr/bin/env bash
# Chooses the jobs that a push has to run (SRD/docs/08-testing.md §6).
#
#   .github/scripts/select-jobs.sh ci.yml|fuzz.yml      in a workflow, with the full git history
#   .github/scripts/select-jobs.sh --files ci.yml|fuzz.yml < changed-files      only the rules
#
# Prints one line, jobs=["name",...], for $GITHUB_OUTPUT. Only a push skips jobs: a pull request
# runs all of them. The changes are counted from the newest commit in this history whose push run
# was green, not from the previous push: that one may have failed or been cancelled. When there
# is no such commit, or a file has no rule below, every job runs.
set -euo pipefail

FILES_ONLY=
[ --files != "${1:-}" ] || { FILES_ONLY=1; shift; }
WORKFLOW=${1:-}
case "$WORKFLOW" in
	ci.yml) ALL="test post-quantum root compat tidy release-build docker" ;;
	fuzz.yml) ALL="fuzz" ;;
	*) echo "usage: $0 [--files] ci.yml|fuzz.yml" >&2; exit 2 ;;
esac

# jobs_for <file>: the jobs that build, run or read this file. The first match counts.
jobs_for() {
	case "$1" in
		# In the image and in the installed files.
		LICENSE) echo "test post-quantum release-build docker" ;;
		# Only read by people, or by nothing that runs on a push (ProVerif isn't on the runners).
		*.md | SRD/* | docs/* | .gitignore | .claude/* | .github/ISSUE_TEMPLATE/*) ;;
		tests/proverif/*.pv | tests/proverif/*.pvl | tests/bench/*) ;;
		.github/workflows/release.yml | docker/release-image.sh) ;;

		.github/workflows/fuzz.yml) echo "fuzz" ;;
		.github/workflows/ci.yml) echo "test post-quantum root compat tidy release-build docker" ;;
		.clang-tidy) echo "tidy" ;;

		Dockerfile | .dockerignore | docker/* | tests/docker/*) echo "docker" ;;
		config/*) echo "test post-quantum root release-build docker" ;;

		tests/e2e/run_compat.sh | tests/compat/build_old.sh) echo "compat" ;;
		tests/e2e/lib.sh) echo "root compat" ;;
		tests/e2e/*) echo "root" ;;
		tests/compat/run.sh) echo "test post-quantum release-build compat" ;;
		tests/fuzz/*) echo "test post-quantum root release-build fuzz" ;;
		tests/unit/* | tests/integration/* | tests/load/* | tests/install/*)
			echo "test post-quantum root release-build" ;;

		cli/*) echo "test post-quantum root compat tidy release-build docker" ;;
		*) echo "$ALL" ;; # the libraries, client, server, CMake, and whatever is new
	esac
}

# green_base: the newest commit of this history whose push run of this workflow passed. That run
# may have skipped jobs too, but only ones that nothing had changed for since an earlier green run.
green_base() {
	local sha
	while read -r sha; do
		if git merge-base --is-ancestor "$sha" HEAD 2>/dev/null; then
			echo "$sha"
			return
		fi
	done < <(gh run list --workflow "$WORKFLOW" --event push --status success --limit 100 \
		--json headSha --jq '.[].headSha')
	return 1
}

# print_jobs <job...>: in the order of $ALL, and only this workflow's jobs.
print_jobs() {
	local job out=
	for job in $ALL; do
		[[ " $* " != *" $job "* ]] || out+="${out:+,}\"$job\""
	done
	echo "jobs=[$out]"
}

if [ -z "$FILES_ONLY" ]; then
	if [ push != "${GITHUB_EVENT_NAME:-}" ]; then
		echo "not a push: every job runs" >&2
		print_jobs $ALL
		exit
	fi
	if ! base=$(green_base) || ! files=$(git diff --name-only --no-renames "$base" HEAD); then
		echo "no green push run to compare with: every job runs" >&2
		print_jobs $ALL
		exit
	fi
	echo "changed since $base, the last green push run:" >&2
else
	files=$(cat)
fi

selected=
while IFS= read -r file; do
	[ -n "$file" ] || continue
	jobs=$(jobs_for "$file")
	echo "  $file: ${jobs:-nothing}" >&2
	selected+=" $jobs"
done <<<"$files"
print_jobs $selected
