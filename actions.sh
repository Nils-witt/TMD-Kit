#!/usr/bin/env bash
# Runs the jobs of .github/workflows/ci.yaml on this machine. It never
# builds or pushes images, publishes releases or deploys anything: the
# other workflows do that, and this script leaves them out.
#
#   ./actions.sh             every job
#   ./actions.sh lint test   only these jobs
#   ./actions.sh -l          list the jobs
#
# As in CI, a failing job doesn't stop the others; the exit status is
# non-zero when any job failed.
#
# Needs Go, golangci-lint (CI runs its latest release, so keep yours
# current) and Docker, which the PostgreSQL and RabbitMQ tests start
# containers on (they skip without it).
set -uo pipefail
cd "$(dirname "$0")" || exit 1

GOVULNCHECK_VERSION=v1.11.0
JOBS=(test lint vulncheck claude-md)

job_test() {
	go mod verify
	go mod tidy -diff
	go build ./...
	go test -race -shuffle=on ./...
}

job_lint() {
	golangci-lint run
}

job_vulncheck() {
	go run "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION" ./...
}

# CI compares with the TMD root's CLAUDE.md on main; here it is the TMD
# root's working copy, by default the parent directory.
job_claude-md() {
	local root="${TMD_ROOT:-..}/CLAUDE.md"
	[ -f "$root" ] || skip "no TMD root CLAUDE.md at $root (set TMD_ROOT)"
	shared() { sed -n '/^## TMD: shared instructions$/,/^<!-- END TMD SHARED -->$/p' "$1"; }
	[ -n "$(shared CLAUDE.md)" ] || { echo "CLAUDE.md: no shared TMD section found" >&2; return 1; }
	diff -u <(shared "$root") <(shared CLAUDE.md)
}

# ---- runner (the same in every TMD repository) ----

# A job that can't run here exits with 3: reported as skipped, not failed.
skip() {
	echo "skipped: $*"
	exit 3
}

run_jobs() {
	local job rc failed=0
	local -a summary=()

	for job in "$@"; do
		printf '\n\033[1m==> %s\033[0m\n' "$job"
		# A subshell per job: set -e ends the job at its first failing step
		# without ending the script, and a job's traps and cd stay its own.
		(
			set -e
			"job_$job"
		)
		rc=$?
		case $rc in
		0) summary+=("ok       $job") ;;
		3) summary+=("skipped  $job") ;;
		*)
			summary+=("FAILED   $job")
			failed=1
			;;
		esac
	done

	printf '\n\033[1m==> summary\033[0m\n'
	printf '  %s\n' "${summary[@]}"
	return "$failed"
}

main() {
	local job k known

	if [ "${1:-}" = -l ] || [ "${1:-}" = --list ]; then
		printf '%s\n' "${JOBS[@]}"
		return 0
	fi
	if [ "${1:-}" = -h ] || [ "${1:-}" = --help ]; then
		sed -n '2,/^set -uo/{/^set -uo/d;s/^# \{0,1\}//;p;}' "$0"
		return 0
	fi

	for job in "$@"; do
		known=0
		for k in "${JOBS[@]}"; do [ "$k" = "$job" ] && known=1; done
		if [ "$known" = 0 ]; then
			echo "unknown job: $job (jobs: ${JOBS[*]})" >&2
			return 2
		fi
	done

	if [ $# -eq 0 ]; then
		set -- "${JOBS[@]}"
	fi
	run_jobs "$@"
}

main "$@"
