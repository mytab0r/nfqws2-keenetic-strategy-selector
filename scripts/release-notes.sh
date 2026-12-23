#!/bin/sh
# Print exactly one release section from CHANGELOG.md. Fail closed if it is
# missing, duplicated, or empty so a tag cannot publish unrelated release notes.
# Usage: sh scripts/release-notes.sh v1.5.0 [CHANGELOG.md]
#   env N2S_CHANNEL=dev|stable (default stable) — dev accepts ## [Unreleased]
set -eu

VERSION="${1:?usage: release-notes.sh VERSION [CHANGELOG.md]}"
CHANGELOG="${2:-CHANGELOG.md}"
CHANNEL="${N2S_CHANNEL:-stable}"

awk -v version="$VERSION" -v channel="$CHANNEL" '
  BEGIN {
    heading = "## [" version "]"
    unreleased_heading = "## [Unreleased]"
    found = 0
    nonempty = 0
    body = ""
  }
  { sub(/\r$/, "") }
  /^## / {
    capture = 0
    if (substr($0, 1, length(heading)) == heading &&
        (length($0) == length(heading) || substr($0, length(heading) + 1, 1) ~ /[ \t]/)) {
      capture = 1
    } else if (channel == "dev" &&
        substr($0, 1, length(unreleased_heading)) == unreleased_heading &&
        (length($0) == length(unreleased_heading) || substr($0, length(unreleased_heading) + 1, 1) ~ /[ \t]/)) {
      capture = 1
    }
    if (capture) found++
    next
  }
  capture {
    if ($0 ~ /[^[:space:]]/) nonempty = 1
    body = body $0 "\n"
  }
  END {
    if (found != 1 || !nonempty) {
      print "Expected one nonempty changelog section for " version > "/dev/stderr"
      if (channel == "dev") {
        print "dev channel also accepts ## [Unreleased]" > "/dev/stderr"
      }
      exit 1
    }
    sub(/^\n+/, "", body)
    sub(/\n+$/, "", body)
    print body
  }
' "$CHANGELOG"
