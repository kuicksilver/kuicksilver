#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# The cheap checks of the hosted CI's lint job, in one list: the job's steps call this script by group, and step 3 of the
# local gate (tools/ci/local-matrix.sh) runs every group in one call, so the list a branch passes locally is the one CI
# runs. A check here needs no Gradle and no network (the job's pins, documentation-site, clang-format and ktlint steps stay
# in build.yml; the group deps needs the BouncyCastle jars of the Gradle distribution, and skips outside CI without them).
# Every check of the chosen groups runs, in the job's order, also after one failed; each gets a one-line result, the
# output of a failed one is printed, and a list of the failed ones ends the run.
#
# Usage: tools/ci/lint-gates.sh [--fast] [--group <name>]... [--verbose] [--list]
#   --fast        only the documentation references and the repository checks (groups docs and gates): seconds
#   --group name  only this group (repeatable; in the order given); without --fast or --group, every group
#   --verbose     print the output of every check, not only of a failed one (CI)
#   --list        print "<group> <check> <command>" for every check of the chosen groups and exit
# KSL_BASE: the base every check that compares with one takes (fuzz-formats.py, test-sleeps.py, sentinel.py,
# race-repeat.sh --list; tools/check/gitbase.py). CI's lint job sets it (empty when there is none); when it is unset here,
# it is gitbase.py's: the merge base of HEAD with origin/main, else with main, as the job computes it for a run that is
# not a push. It is exported, so every check sees the same one.
# Exit status: 0 when every check passed (a check whose tool is missing outside CI is skipped and says so); 1 when one
# failed; 2 on a usage error.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"; cd "$root" || exit 2

# <group>|<check>|<command>, in the order of the lint job's steps (.github/workflows/build.yml)
checks=(
  "docs|doc-refs|bash tools/check/doc-refs.sh"
  "docs|code-refs|python3 -I tools/check/code-refs.py"
)
for c in test-discovery test-count test-sleeps env-apis rfc-tests reproducers fuzz-formats deadline-sites transport-closes \
  test-hooks select-races race-tests wall-bounds real-time tracked-hashes wildcard-binds sentinel kdoc-links verification-pins test-reads tracked-files rfc-blocks plan-rows \
  negative-controls testcerts-sync samples-versions; do
  checks+=("gates|$c|python3 -I tools/check/$c.py")
done
for t in ar-diff llvm-tool android-keep-rules aar-kotlin-module doc-refs code-refs test-discovery test-bytecode test-count test-sleeps env-apis \
  rfc-tests reproducers fuzz-formats commit-msg deadline-sites transport-closes test-hooks select-races race-tests wall-bounds real-time \
  tracked-hashes wildcard-binds sentinel kdoc-links art7-loops verification-pins test-reads tracked-files rfc-blocks plan-rows \
  bom-coverage gitbase sans-io build-paths pins negative-controls testcerts-sync samples-versions; do
  checks+=("negatives|$t-test|bash tools/check/$t-test.sh")
done
# the planted-bug controls' anchors still match the code (the full runs are fuzz.yml's weekly reproducers job)
checks+=(
  "gates|version|python3 -I tools/release/version.py scan"
  "negatives|version-test|bash tools/release/version-test.sh"
  "gates|planted-anchors|bash tools/fuzz/planted-check.sh --anchors"
  "gates|h3-planted-anchors|bash tools/fuzz/h3-planted-check.sh --anchors"
  "negatives|planted-check-test|bash tools/fuzz/planted-check-test.sh"
)
# needs java and the BouncyCastle jars of the Gradle distribution: the gradle-deps job runs it, after Gradle ran
checks+=("deps|pin-metadata-test|bash tools/check/pin-metadata-test.sh")
checks+=(
  "negatives|config-0.3-test|bash tools/migrate/config-0.3-test.sh"
  "negatives|lint-gates-test|bash tools/ci/lint-gates-test.sh"
  "openssl-patch|apply-patch-test|bash tools/openssl/apply-patch-test.sh"
  "race-repeat|race-repeat-test|bash tools/ci/race-repeat-test.sh"
  'race-repeat|race-repeat-list|if [ -n "$KSL_BASE" ]; then bash tools/ci/race-repeat.sh --list --base "$KSL_BASE"; else echo "race-repeat: no base commit, nothing listed"; fi'
  "fuzz-campaign|campaign-test|bash tools/fuzz/campaign-test.sh"
  "interop|peer-images-test|bash tools/interop/peer-images-test.sh"
  "interop|environment-test|bash tools/interop/environment-test.sh"
  "interop|interop-host-test|bash tools/ci/interop-host-test.sh"
  "interop|check-perf-test|bash tools/interop/check-perf-test.sh"
  "interop|interop-image-gate-test|bash tools/ci/interop-image-gate-test.sh"
  "interop|wide-peers|python3 -I tools/interop/wide-peers.py check"
  "interop|wide-peers-test|bash tools/interop/wide-peers-test.sh"
  "interop|merge-results-test|bash tools/interop/merge-results-test.sh"
  "reliability|reliability-test|bash tools/report/reliability-test.sh"
  "local-matrix|local-matrix-test|bash tools/ci/local-matrix-test.sh"
  "local-matrix|step-tests-test|bash tools/ci/step-tests-test.sh"
  "local-matrix|changed-modules-test|bash tools/ci/changed-modules-test.sh"
  "local-matrix|avd-api24-test|bash tools/ci/avd-api24-test.sh"
  "local-matrix|sentinel-slow-test|bash tools/ci/sentinel-slow-test.sh"
  "connected-retry|android-connected-check-test|bash tools/ci/android-connected-check-test.sh"
  "gradlew-retry|gradlew-retry-test|bash tools/ci/gradlew-retry-test.sh"
  "rfc-table|rfc-table|bash tools/check/rfc-table.sh"
  "rfc-table|rfc-table-test|bash tools/check/rfc-table-test.sh"
  "hpack|gen-tables|python3 tools/http/gen-tables.py --check"
  "hpack|gen-qpack-tables|python3 tools/http3/gen-qpack-tables.py --check"
  "hpack|field-vectors|python3 tools/http/gen-field-vectors.py --check"
  "links|links|bash tools/check/links.sh"
  "site-paths|site-paths|bash tools/check/site-paths.sh"
  "site-paths|site-paths-test|bash tools/check/site-paths-test.sh"
  "guide-sync|guide-sync|bash tools/check/guide-sync.sh"
  "guide-sync|guide-sync-test|bash tools/check/guide-sync-test.sh"
  "config-table|config-table|bash tools/check/config-table.sh"
  "config-table|config-table-test|bash tools/check/config-table-test.sh"
  "troubleshooting|troubleshooting-msgs|bash tools/check/troubleshooting-msgs.sh"
  "troubleshooting|troubleshooting-msgs-test|bash tools/check/troubleshooting-msgs-test.sh"
  "troubleshooting|keep-rules-doc|python3 -I tools/check/keep-rules-doc.py"
  "troubleshooting|keep-rules-doc-test|bash tools/check/keep-rules-doc-test.sh"
  "fuzz-case-sync|fuzz-case-sync|bash tools/check/fuzz-case-sync.sh"
  "fuzz-seal|fuzz-seal-test|bash tools/check/fuzz-seal-test.sh"
  "fuzz-case-sync|fuzz-case-sync-test|bash tools/check/fuzz-case-sync-test.sh"
  "llms-full|llms-full|bash tools/check/llms-full.sh --check"
  "llms-full|llms-full-test|bash tools/check/llms-full-test.sh"
  "translations|translations|python3 -I tools/check/translations.py"
  "translations|translations-test|bash tools/check/translations-test.sh"
  "verify-pages|verify-test|bash tools/docs/verify-test.sh"
  "verify-pages|history-test|bash tools/docs/history-test.sh"
  "spdx|spdx|bash tools/check/spdx.sh ."
  'shell|syntax|rc=0; while IFS= read -r f; do bash -n "$f" || rc=1; done < <(git ls-files "*.sh"); exit $rc'
  'shell|shellcheck|if ! command -v shellcheck > /dev/null; then [ "${CI:-}" != true ] || { echo "no shellcheck"; exit 1; }; echo "shellcheck not installed: skipped"; exit 77; fi; git ls-files "*.sh" | xargs shellcheck -S error'
)
# a test of this script swaps the list for its own (tools/ci/lint-gates-test.sh)
if [ -n "${KSL_LINT_GATES_LIST:-}" ]; then
  checks=(); while IFS= read -r l; do [ -z "$l" ] || checks+=("$l"); done < "$KSL_LINT_GATES_LIST"
fi

usage() { sed -n '11,15p' "$0" >&2; exit 2; }
groups=(); verbose=0; list=0; fast=0
while [ $# -gt 0 ]; do
  case "$1" in
    --fast) fast=1; shift ;;
    --group) [ $# -ge 2 ] || usage; groups+=("$2"); shift 2 ;;
    --verbose) verbose=1; shift ;;
    --list) list=1; shift ;;
    *) usage ;;
  esac
done
[ "$fast" = 0 ] || groups+=(docs gates)
known=" $(for c in "${checks[@]}"; do printf '%s ' "${c%%|*}"; done)"
for g in ${groups[@]+"${groups[@]}"}; do
  case "$known" in *" $g "*) ;; *) echo "lint-gates: no group '$g'" >&2; exit 2 ;; esac
done
if [ ${#groups[@]} -eq 0 ]; then
  sel=("${checks[@]}")
else
  sel=(); for g in "${groups[@]}"; do for c in "${checks[@]}"; do [ "${c%%|*}" != "$g" ] || sel+=("$c"); done; done
fi
if [ "$list" = 1 ]; then
  for c in "${sel[@]}"; do g=${c%%|*}; r=${c#*|}; printf '%s %s %s\n' "$g" "${r%%|*}" "${r#*|}"; done
  exit 0
fi

if [ -z "${KSL_BASE+set}" ]; then
  KSL_BASE=$(python3 -I tools/check/gitbase.py 2>/dev/null || true)
fi
export KSL_BASE
echo "lint-gates: ${#sel[@]} checks, base: ${KSL_BASE:-none}"
out=$(mktemp); trap 'rm -f "$out"' EXIT
failed=(); skipped=()
for c in "${sel[@]}"; do
  g=${c%%|*}; r=${c#*|}; name=${r%%|*}; cmd=${r#*|}
  t0=$SECONDS
  bash -c "$cmd" < /dev/null > "$out" 2>&1; st=$?
  dt=$((SECONDS - t0))
  if [ "$st" = 0 ]; then res=ok
  elif [ "$st" = 77 ] && [ "${CI:-}" != true ]; then res=skip; skipped+=("$g/$name")
  else res=FAIL; failed+=("$g/$name"); fi
  if [ "$verbose" = 1 ] || [ "$res" = FAIL ]; then sed "s|^|  $name: |" "$out"; fi
  printf '%-4s %-15s %-28s %3ds\n' "$res" "$g" "$name" "$dt"
done
[ ${#skipped[@]} -eq 0 ] || echo "lint-gates: skipped (tool missing): ${skipped[*]}"
if [ ${#failed[@]} -gt 0 ]; then
  echo "lint-gates: FAIL ${failed[*]}"; exit 1
fi
echo "lint-gates: passed, $((${#sel[@]} - ${#skipped[@]})) run, ${#skipped[@]} skipped"
