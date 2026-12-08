#!/usr/bin/env bash
# Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Render a release's notes from relay.md and print them on stdout.
#
#   render.sh <version> <changes-file>
#
# The notes used to be one double-quoted `gh release create --notes "..."`
# argument in nightly-release.yml, and bash's quoting leaked into what was
# published: every `\\\\` line continuation reached readers as a literal `\\`,
# so the bare-binary download, the `upgrade-relay.sh` pipe and the cosign
# verification each failed when pasted. That text was also all a release ever
# said: nothing in it could change from one release to the next, so no relay
# release said what had changed in it. The text now lives in a plain Markdown
# file and is substituted as data, so what is in it is what gets published.
# Run this locally to see exactly what a release will say.
set -euo pipefail

# The quoted replacements below are literal only from bash 4.3 on (older
# bash keeps the quotes); macOS still ships 3.2 as /bin/bash.
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3) )); then
    echo "render.sh needs bash 4.3 or newer (this is ${BASH_VERSION})" >&2
    exit 2
fi

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <version> <changes-file>" >&2
    exit 2
fi

dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
version="$1"
changes="$(cat "$2")"

template="$(cat "${dir}/relay.md")"
# Check the template before filling it: each placeholder the right number of
# times, and no other brace anywhere. A placeholder that lost or gained a
# brace would otherwise be published as written, so the template holds no
# braces of its own.
count() { grep -o "$1" <<< "${template}" | wc -l; }
if [ "$(count '{{VERSION}}')" -lt 1 ] || [ "$(count '{{CHANGES}}')" -ne 1 ]; then
    echo "relay.md needs {{VERSION}} at least once and {{CHANGES}} exactly once" >&2
    exit 1
fi
stripped="${template//'{{VERSION}}'/}"
stripped="${stripped//'{{CHANGES}}'/}"
if grep -n '[{}]' <<< "${stripped}" >&2; then
    echo "relay.md has a brace outside a known placeholder (above; a misspelt one?)" >&2
    exit 1
fi

# Quoted replacements are literal: with bash 5.2's patsub_replacement an
# unquoted `&` in the replacement would stand for the matched text. CHANGES
# goes in last, so a commit subject that happens to contain a placeholder is
# published as written.
notes="${template//'{{VERSION}}'/"${version}"}"
notes="${notes//'{{CHANGES}}'/"${changes}"}"

printf '%s\n' "${notes}"
