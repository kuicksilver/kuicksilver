#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# The version a commit's build names by default (build-logic, kuicksilver.kmp: kuicksilver.version's default, e.g.
# 0.3.0-SNAPSHOT): the release that commit prepares. The pages workflow names a development snapshot and each benchmark
# history entry by it (.github/workflows/pages.yml). Run inside a checkout that has the commit.
# Usage: tools/docs/version-at.sh <commit>
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <commit>" >&2; exit 2; }
v=$(git show "$1:build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts" \
  | sed -n 's/^version = providers.gradleProperty("kuicksilver.version").getOrElse("\([^"]*\)")$/\1/p')
[ -n "$v" ] || { echo "version-at.sh: no default version in build-logic at $1" >&2; exit 1; }
echo "$v"
