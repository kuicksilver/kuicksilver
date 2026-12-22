#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# The day a version was released, as the site's version table shows it: when its tag v<version> was made, in UTC (an
# annotated tag's own date; a lightweight one's commit). The commit under the tag can be a day older. Run inside a
# checkout that has the tag (.github/workflows/pages.yml, resolve; tools/docs/site.sh).
# Usage: tools/docs/release-date.sh <version>     prints e.g. 2027-01-02T03:04:05Z; exit 1 without such a tag
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <version>" >&2; exit 2; }
date="$(TZ=UTC git for-each-ref --format='%(creatordate:format-local:%Y-%m-%dT%H:%M:%SZ)' "refs/tags/v$1")"
[ -n "$date" ] || { echo "release-date.sh: no tag v$1" >&2; exit 1; }
printf '%s\n' "$date"
