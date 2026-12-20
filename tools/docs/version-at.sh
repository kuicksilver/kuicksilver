#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# The version a commit's build names by default (build-logic, kuicksilver.kmp: kuicksilver.version's default, e.g.
# 0.3.0-SNAPSHOT): the release that commit prepares. The pages workflow names a development snapshot and each benchmark
# history entry by it (.github/workflows/pages.yml). Run inside a checkout that has the commit. The reading is
# tools/release/version.py's (`default`), the one version source of every tool.
# Without a commit, the working tree's (the local gate's dev site, consumer-smoke.sh's default).
# Usage: tools/docs/version-at.sh [<commit>]
set -euo pipefail
[ $# -le 1 ] || { echo "usage: $0 [<commit>]" >&2; exit 2; }
exec python3 -I "$(dirname "$0")/../release/version.py" default "$@"
