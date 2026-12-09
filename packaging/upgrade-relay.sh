#!/usr/bin/env bash
# Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# upgrade-relay.sh — operator-run upgrade for an installed bilbycast-relay.
#
# Usage on the relay host (as root):
#
#   curl -fsSL https://github.com/Bilbycast/bilbycast-relay/releases/latest/download/upgrade-relay.sh \
#     | sudo bash
#
# Or, with options:
#
#   sudo ./upgrade-relay.sh \
#       [--channel stable]                 # release channel (only 'stable' is published today)
#       [--service bilbycast-relay]        # systemd unit name
#       [--binary-path /usr/local/bin/bilbycast-relay]
#                                          # auto-detected from the unit's ExecStart if omitted
#       [--health-url http://127.0.0.1:4480/health]
#                                          # post-restart health probe (relay /health is
#                                          # always public — no Bearer token needed)
#       [--health-timeout 30]              # seconds to wait for /health
#       [--no-verify-cosign]               # skip Sigstore signature verification
#                                          #   (still verifies SHA-256 from the manifest;
#                                          #   only set this on air-gapped boxes that can't
#                                          #   install cosign)
#       [--no-rollback]                    # don't auto-restore the previous binary on
#                                          #   health-check failure
#       [--target-version <semver>]        # pin to a specific tag instead of latest
#       [--dry-run]                        # download + verify; print what WOULD happen,
#                                          #   then exit without touching the running service
#
# What the script does:
#   1. Resolves the running unit's binary path from `systemctl cat`.
#   2. Downloads `manifest.json` + `manifest.sig.bundle` for the requested
#      channel/version from the release.
#   3. Verifies the Sigstore signature against the production identity
#      allowlist (Fulcio cert subject = the publishing workflow at a
#      `refs/tags/v*` ref). Installs cosign on demand if missing, with
#      its own checksum verified against the upstream release page.
#   4. Reads the matching artefact's SHA-256 from the verified manifest
#      for this host's arch (x86_64-linux or aarch64-linux), downloads
#      the tarball, verifies the hash.
#   5. Compares against the running version; no-op if equal.
#   6. Stops the service, swaps the binary atomically (mv -Tf), starts
#      the service. A viewer portal on the same host is upgraded with it:
#      its binary, and its packaged unit file when that changed and still
#      runs what the packaged one runs (drop-ins are kept).
#   7. Polls /health. On failure, restores the previous binary and
#      restarts (unless --no-rollback).
#   8. Exits 0 only when the new version reports healthy.
#
# The opaque forwarder is stateless: a restart drops connected edges,
# which all reconnect automatically. Operators who care about
# zero-disruption upgrades should run multiple relay instances behind a
# load balancer and rolling-upgrade them one at a time.
#
# **A distribution relay carries state, but a restart no longer costs the
# DVR window.** `OriginStore::new` adopts whatever is already in the origin
# root (src/distribution/origin.rs): the eviction queue is rebuilt from the
# segments' mtimes, oldest first, and the byte counters from their sizes, so
# the window survives the swap. Two things must stay true across it —
# `distribution.origin_storage_dir` still points at the same directory, and
# the `.bilbycast-origin` marker in it is left alone, because a non-empty
# root carrying no marker is refused at startup rather than adopted.
# The residual gap is manifests and `init.mp4`, which are held in memory and
# die with the process. The edge re-publishes both, but not at the same
# rate: a manifest goes up on every chunk emission, while `init.mp4` rides a
# 30 s timer (`INIT_REPUBLISH_INTERVAL` in the edge's `engine::cmaf`, which
# only drops to 1 s once an init PUT has itself failed). Until it lands, a
# playlist names an `#EXT-X-MAP` the origin does not have, so a player
# cannot start or seek — up to half a minute after the relay is back. No
# edge restart is needed. This script reports the held window before the
# swap; see relay issues #6 and #8.

set -euo pipefail

# ── Defaults ──────────────────────────────────────────────────────────
RELEASE_REPO="${RELEASE_REPO:-Bilbycast/bilbycast-relay}"
COSIGN_VERSION="${COSIGN_VERSION:-v2.4.1}"

CHANNEL="stable"
SERVICE_NAME="bilbycast-relay"
SYSTEMD_UNIT_DIR="${SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
BINARY_PATH=""
HEALTH_URL="http://127.0.0.1:4480/health"
HEALTH_TIMEOUT=30
VERIFY_COSIGN=1
ROLLBACK=1
TARGET_VERSION=""
DRY_RUN=0
# auto | distribution | default. `auto` keeps whatever is installed.
VARIANT="${VARIANT:-auto}"

# ── Argument parsing ──────────────────────────────────────────────────
usage() {
    sed -n '4,40p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --channel) CHANNEL="$2"; shift 2;;
        --service) SERVICE_NAME="$2"; shift 2;;
        --binary-path) BINARY_PATH="$2"; shift 2;;
        --health-url) HEALTH_URL="$2"; shift 2;;
        --health-timeout) HEALTH_TIMEOUT="$2"; shift 2;;
        --no-verify-cosign) VERIFY_COSIGN=0; shift;;
        --no-rollback) ROLLBACK=0; shift;;
        --target-version) TARGET_VERSION="$2"; shift 2;;
        --dry-run) DRY_RUN=1; shift;;
        --variant) VARIANT="$2"; shift 2;;
        -h|--help) usage; exit 0;;
        *) echo "Unknown argument: $1" >&2; usage; exit 1;;
    esac
done

# ── Which build is installed? ─────────────────────────────────────────
# The manifest carries two artefacts per arch — `distribution` and
# `default` — and an upgrade must keep the relay on the one it is already
# running. Picking `head -1` of the arch match (what this script used to
# do) works only because `-distribution.tar.gz.sha256` happens to sort
# before `.tar.gz.sha256` in a glob in another repo. If that ever moves,
# a working distribution relay is silently replaced by the lean forwarder:
# every WHEP viewer drops, the origin 404s, and `/health` still answers
# `ok` because it carries no variant field, so the rollback below never
# fires.
#
# THREE-VALUED ON PURPOSE. "No match" is not proof of a lean build — the
# probe also comes up empty when grep lacks `-a` (busybox), when
# ExecStart resolves to a wrapper script rather than the ELF, or when the
# file simply cannot be read. Each of those would downgrade a live
# distribution relay. So a negative is only believed once a positive
# control proves the probe can read this file at all, and anything
# ambiguous falls back to the previous behaviour.
#
# `/whep/` and `str0m` are present only in a distribution build.
# Do NOT probe for `viewer-distribution`: that string appears in BOTH
# variants (it is a config-field name compiled unconditionally), so it
# would report every lean relay as distribution.
detect_installed_variant() {   # -> distribution | default | unknown
    local bin="$1"
    [[ -r "${bin}" ]] || { echo unknown; return; }
    if grep -qa '/whep/' "${bin}" 2>/dev/null; then echo distribution; return; fi
    # Positive control: a metric name every relay binary carries, in both
    # variants. If this does not match either, the probe is not working
    # and its silence means nothing.
    if grep -qa 'bilbycast_relay_udp_sessions_total' "${bin}" 2>/dev/null; then
        echo default; return
    fi
    echo unknown
}

# ── Pre-flight ────────────────────────────────────────────────────────
if [[ "$(id -u)" -ne 0 ]]; then
    echo "upgrade-relay.sh must run as root (sudo)." >&2
    exit 1
fi

if [[ ! "${CHANNEL}" =~ ^(stable|nightly|beta)$ ]]; then
    echo "Channel must be stable | nightly | beta; got: ${CHANNEL}" >&2
    exit 1
fi

case "$(uname -m)-$(uname -s)" in
    x86_64-Linux)  ARCH="x86_64-linux";;
    aarch64-Linux) ARCH="aarch64-linux";;
    *)
        echo "Unsupported host: $(uname -m) on $(uname -s)" >&2
        echo "bilbycast-relay is published for x86_64-linux and aarch64-linux." >&2
        exit 1
        ;;
esac

need_pkg() {
    local pkg="$1"
    command -v "${pkg}" > /dev/null 2>&1 || {
        echo "${pkg} is required but not installed. Install via your package manager." >&2
        exit 1
    }
}
need_pkg curl
need_pkg jq
need_pkg sha256sum
need_pkg systemctl

# ── Resolve the live binary path from the systemd unit ────────────────
if [[ -z "${BINARY_PATH}" ]]; then
    if ! systemctl cat "${SERVICE_NAME}" > /dev/null 2>&1; then
        echo "systemd unit '${SERVICE_NAME}' not found." >&2
        echo "Pass --service <name> if your unit has a different name," >&2
        echo "or --binary-path <path> to skip auto-detection." >&2
        exit 1
    fi
    EXEC_LINE="$(systemctl cat "${SERVICE_NAME}" | awk -F'=' '/^ExecStart=/ { sub(/^ExecStart=/, ""); print; exit }')"
    EXEC_LINE="${EXEC_LINE#[-+!]}"
    EXEC_LINE="${EXEC_LINE#[-+!]}"
    BINARY_PATH="$(awk '{ print $1 }' <<< "${EXEC_LINE}")"
fi

if [[ -z "${BINARY_PATH}" || ! -x "${BINARY_PATH}" ]]; then
    echo "Could not locate executable bilbycast-relay binary." >&2
    echo "  Resolved path: '${BINARY_PATH}'" >&2
    exit 1
fi

echo "── bilbycast-relay upgrade ──"
echo "  Release repo  : ${RELEASE_REPO}"
echo "  Channel       : ${CHANNEL}"
echo "  Arch          : ${ARCH}"
echo "  Service       : ${SERVICE_NAME}"
echo "  Binary path   : ${BINARY_PATH}"
echo "  Health URL    : ${HEALTH_URL}"
echo "  Verify cosign : $([[ ${VERIFY_COSIGN} -eq 1 ]] && echo "yes" || echo "NO (insecure)")"
echo "  Auto-rollback : $([[ ${ROLLBACK} -eq 1 ]] && echo yes || echo no)"
echo "  Dry run       : $([[ ${DRY_RUN} -eq 1 ]] && echo yes || echo no)"
echo

CURRENT_VERSION="$("${BINARY_PATH}" --version 2>/dev/null | awk '{ print $NF }' || echo unknown)"
echo "Currently installed: ${CURRENT_VERSION}"

# ── cosign (only if verifying) ────────────────────────────────────────
ensure_cosign() {
    [[ "${VERIFY_COSIGN}" -eq 1 ]] || return 0
    if command -v cosign > /dev/null 2>&1; then
        echo "Using existing cosign: $(command -v cosign)"
        return
    fi
    echo "Installing cosign ${COSIGN_VERSION} into /usr/local/bin/cosign…"
    local cosign_arch
    case "${ARCH}" in
        x86_64-linux)  cosign_arch="amd64";;
        aarch64-linux) cosign_arch="arm64";;
    esac
    local asset="cosign-linux-${cosign_arch}"
    local url="https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/${asset}"
    local checksum_url="https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign_checksums.txt"
    curl -fsSL -o /tmp/cosign "${url}"
    local expected
    expected="$(curl -fsSL "${checksum_url}" | awk -v a="${asset}" '$2 == a {print $1}')"
    if [[ -z "${expected}" ]]; then
        echo "Could not fetch cosign checksum for ${asset} from ${checksum_url}" >&2
        exit 1
    fi
    local got
    got="$(sha256sum /tmp/cosign | awk '{ print $1 }')"
    if [[ "${got}" != "${expected}" ]]; then
        echo "cosign checksum mismatch: expected ${expected}, got ${got}" >&2
        exit 1
    fi
    install -m 0755 /tmp/cosign /usr/local/bin/cosign
    rm /tmp/cosign
    echo "cosign installed."
}
ensure_cosign

# ── Download manifest + signature ─────────────────────────────────────
WORK_DIR="$(mktemp -d -t bilbycast-relay-upgrade-XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT
cd "${WORK_DIR}"

if [[ -n "${TARGET_VERSION}" ]]; then
    RELEASE_BASE="https://github.com/${RELEASE_REPO}/releases/download/v${TARGET_VERSION}"
else
    RELEASE_BASE="https://github.com/${RELEASE_REPO}/releases/latest/download"
fi

echo "Downloading manifest.json + manifest.sig.bundle from ${RELEASE_BASE}…"
curl -fsSL -o manifest.json       "${RELEASE_BASE}/manifest.json"
curl -fsSL -o manifest.sig.bundle "${RELEASE_BASE}/manifest.sig.bundle"

# ── Verify Sigstore signature ─────────────────────────────────────────
if [[ "${VERIFY_COSIGN}" -eq 1 ]]; then
    echo "Verifying Sigstore signature (issuer = GitHub Actions OIDC, identity = ${RELEASE_REPO})…"
    COSIGN_EXPERIMENTAL=1 cosign verify-blob \
        --bundle manifest.sig.bundle \
        --certificate-identity-regexp "https://github\\.com/${RELEASE_REPO//\//\\/}/\\.github/workflows/nightly-release\\.yml@refs/tags/v.*" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        manifest.json
else
    echo "WARNING: Sigstore verification disabled (--no-verify-cosign). Falling back to SHA-256-only trust." >&2
fi

VERSION="$(jq -r '.version' manifest.json)"
DEVICE_TYPE="$(jq -r '.device_type' manifest.json)"
CHANNEL_IN_MANIFEST="$(jq -r '.channel' manifest.json)"

if [[ "${DEVICE_TYPE}" != "relay" ]]; then
    echo "Manifest device_type mismatch: expected 'relay', got '${DEVICE_TYPE}'." >&2
    echo "(Pointed at the wrong release repo?)" >&2
    exit 1
fi
if [[ "${CHANNEL_IN_MANIFEST}" != "${CHANNEL}" ]]; then
    echo "Manifest channel mismatch: requested ${CHANNEL}, got ${CHANNEL_IN_MANIFEST}." >&2
    exit 1
fi

echo "Manifest version: ${VERSION}"

if [[ "${VERSION}" == "${CURRENT_VERSION}" ]]; then
    echo "Already on ${VERSION}. Nothing to do."
    exit 0
fi

# Resolve which variant to install, then select it explicitly so the
# answer no longer depends on the manifest's artefact ORDER.
if [[ "${VARIANT}" == "auto" ]]; then
    DETECTED="$(detect_installed_variant "${BINARY_PATH}")"
else
    DETECTED="${VARIANT}"
fi
case "${DETECTED}" in
    distribution|default)
        echo "  Variant       : ${DETECTED}$([[ "${VARIANT}" == "auto" ]] && echo ' (detected)' || echo ' (requested)')"
        ;;
    *)
        # Could not tell. Reproduce the previous behaviour rather than
        # guess `default` — guessing wrong here takes a live distribution
        # relay off air, and guessing wrong the other way costs nothing.
        echo "  Variant       : could not detect; keeping the previous selection rule"
        ;;
esac

ARTEFACT_URL=""
ARTEFACT_SHA256=""
if [[ "${DETECTED}" == "distribution" || "${DETECTED}" == "default" ]]; then
    ARTEFACT_URL="$(jq -r --arg arch "${ARCH}" --arg v "${DETECTED}" \
        '.artefacts[] | select(.arch == $arch and .variant == $v) | .url' manifest.json | head -1)"
    ARTEFACT_SHA256="$(jq -r --arg arch "${ARCH}" --arg v "${DETECTED}" \
        '.artefacts[] | select(.arch == $arch and .variant == $v) | .sha256' manifest.json | head -1)"
fi
# Fallback: an older manifest with no `variant` key, or a requested
# variant this release does not carry. Same rule this script always used.
if [[ -z "${ARTEFACT_URL}" || "${ARTEFACT_URL}" == "null" ]]; then
    [[ "${DETECTED}" == "distribution" || "${DETECTED}" == "default" ]] \
        && echo "  note: no '${DETECTED}' artefact in this manifest — falling back to the first for this arch" >&2
    ARTEFACT_URL="$(jq -r --arg arch "${ARCH}" \
        '.artefacts[] | select(.arch == $arch) | .url' manifest.json | head -1)"
    ARTEFACT_SHA256="$(jq -r --arg arch "${ARCH}" \
        '.artefacts[] | select(.arch == $arch) | .sha256' manifest.json | head -1)"
fi

if [[ -z "${ARTEFACT_URL}" || "${ARTEFACT_URL}" == "null" ]]; then
    echo "No artefact for arch=${ARCH} in manifest." >&2
    echo "Available:" >&2
    jq -r '.artefacts[] | "  \(.arch) / \(.variant)"' manifest.json >&2
    exit 1
fi

# Defence-in-depth host check: even a Sigstore-signed manifest cannot
# redirect downloads outside github.com.
ARTEFACT_HOST="$(awk -F[/:] '{ print $4 }' <<< "${ARTEFACT_URL}")"
case "${ARTEFACT_HOST}" in
    github.com|objects.githubusercontent.com) ;;
    *) echo "Manifest artefact URL host '${ARTEFACT_HOST}' is not in the allowlist." >&2; exit 1;;
esac

echo "Downloading ${ARTEFACT_URL}…"
curl -fsSL -o release.tar.gz "${ARTEFACT_URL}"
GOT_SHA="$(sha256sum release.tar.gz | awk '{ print $1 }')"
if [[ "${GOT_SHA}" != "${ARTEFACT_SHA256}" ]]; then
    echo "Tarball SHA-256 mismatch: expected ${ARTEFACT_SHA256}, got ${GOT_SHA}" >&2
    exit 1
fi
echo "Tarball SHA-256 matches manifest."

# ── Extract + locate the new binary ───────────────────────────────────
mkdir staging
tar -xzf release.tar.gz -C staging
NEW_BIN="$(find staging -maxdepth 3 -name bilbycast-relay -type f | head -1)"
if [[ -z "${NEW_BIN}" || ! -x "${NEW_BIN}" ]]; then
    echo "Tarball did not contain an executable bilbycast-relay binary." >&2
    exit 1
fi

NEW_VERSION_REPORTED="$("${NEW_BIN}" --version 2>/dev/null | awk '{ print $NF }' || echo unknown)"
if [[ "${NEW_VERSION_REPORTED}" != "${VERSION}" && "${NEW_VERSION_REPORTED}" != "unknown" ]]; then
    echo "WARNING: tarball binary reports version '${NEW_VERSION_REPORTED}' but manifest claims '${VERSION}'." >&2
    echo "Continuing — the manifest is signed and authoritative." >&2
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo
    echo "── Dry run complete ──"
    echo "  Would replace : ${BINARY_PATH} (current: ${CURRENT_VERSION})"
    echo "  With          : ${NEW_BIN} (manifest: ${VERSION})"
    echo "  Then          : systemctl restart ${SERVICE_NAME}; poll ${HEALTH_URL}"
    exit 0
fi

# ── Atomic binary swap ────────────────────────────────────────────────
PREV_BACKUP="${BINARY_PATH}.previous"
NEW_STAGED="${BINARY_PATH}.new"

ORIG_OWNER="$(stat -c '%u:%g' "${BINARY_PATH}")"
ORIG_MODE="$(stat -c '%a' "${BINARY_PATH}")"

cp "${NEW_BIN}" "${NEW_STAGED}"
chown "${ORIG_OWNER}" "${NEW_STAGED}"
chmod "${ORIG_MODE}" "${NEW_STAGED}"

# The restart keeps the DVR window — it is adopted, not wiped. Say what is
# on disk anyway, because the one thing that can still lose it is a swap
# that moves the origin root or clears its marker.
#
# Report, never block: this script is a published release asset that is
# curled and run non-interactively, and a prompt here would hang an
# unattended upgrade. Every probe is `|| true`-guarded — `set -euo
# pipefail` is active, and an operator whose relay.json cannot be parsed
# must still get their upgrade rather than an exit 1 from a warning.
if [[ "${DETECTED}" == "distribution" ]] || \
   grep -qa '/whep/' "${BINARY_PATH}" 2>/dev/null; then
    ORIGIN_ROOT="$(jq -r '.distribution.origin_storage_dir // "/var/lib/bilbycast/relay/origin"' \
        /etc/bilbycast/relay.json 2>/dev/null || echo /var/lib/bilbycast/relay/origin)"
    # Every extension `is_media_segment` accepts, not just `.m4s` — a `.ts`,
    # CMAF or thumbnail window would otherwise report as an empty origin.
    # `init.mp4` is excluded there and here: it lives in memory, not on disk.
    SEG_COUNT="$(find "${ORIGIN_ROOT}" -type f \
        \( -iname '*.m4s' -o -iname '*.ts' -o -iname '*.cmfv' -o -iname '*.cmfa' \
           -o -iname '*.cmf' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.webp' \
           -o -iname '*.png' -o \( -iname '*.mp4' -a -not -iname '*init*' \) \) \
        2>/dev/null | wc -l || echo 0)"
    echo
    echo "  This is a distribution relay. The DVR origin at ${ORIGIN_ROOT}"
    echo "  holds ${SEG_COUNT} segment(s), and they are ADOPTED across the restart,"
    echo "  not cleared. Leave that directory and its .bilbycast-origin marker in"
    echo "  place — a non-empty root with no marker is refused at startup rather"
    echo "  than adopted. Manifests and init.mp4 are memory-only: the edge puts a"
    echo "  manifest back on the next chunk, but init.mp4 on a 30 s timer, and"
    echo "  until it lands players cannot start or seek."
    echo "  No edge restart needed. See relay issues #6 and #8."
    echo

    # The service user must be able to write the origin root, or the
    # distribution subsystem stops at startup. Since relay#15 that no longer
    # takes the forwarder down with it, but viewers, the origin and DVR stay
    # down until it is fixed — and a distribution binary runs the subsystem
    # even with no `distribution` block in relay.json. On 2026-09-22 a
    # root-owned origin directory did exactly this on a host that used no
    # distribution at all. Report, never block (see above).
    #
    # Only when the subsystem will run: the new binary is a distribution
    # build (an `unknown` read still probes) and relay.json has not opted out.
    # Not `.distribution.enabled // true` — jq's `//` treats `false` as absent;
    # an unreadable relay.json makes jq fail, so the probe runs.
    DIST_WILL_RUN=1
    if [[ "$(detect_installed_variant "${NEW_STAGED}")" == "default" ]]; then
        DIST_WILL_RUN=0
    fi
    if jq -e '.distribution.enabled == false' /etc/bilbycast/relay.json > /dev/null 2>&1; then
        DIST_WILL_RUN=0
    fi
    SERVICE_USER="$(systemctl show --property=User --value "${SERVICE_NAME}" 2>/dev/null || true)"
    if [[ "${DIST_WILL_RUN}" -eq 1 && -n "${SERVICE_USER}" && "${SERVICE_USER}" != "root" ]] \
       && command -v runuser > /dev/null 2>&1; then
        # The directory itself when it exists, else the nearest ancestor that
        # does — the relay creates the root, so that is where it must write. A
        # relative origin_storage_dir is relative to the unit's working
        # directory, not to wherever this script was started.
        PROBE_DIR="${ORIGIN_ROOT}"
        if [[ "${PROBE_DIR}" != /* ]]; then
            PROBE_DIR="$(systemctl show --property=WorkingDirectory --value "${SERVICE_NAME}" 2>/dev/null || true)/${PROBE_DIR}"
            [[ "${PROBE_DIR}" == /* ]] || PROBE_DIR="/${PROBE_DIR}"
        fi
        ORIGIN_ABS="${PROBE_DIR}"
        while [[ ! -e "${PROBE_DIR}" && "${PROBE_DIR}" != "/" ]]; do
            PROBE_DIR="$(dirname "${PROBE_DIR}")"
        done
        # The relay reads the root and rewrites its `.bilbycast-origin` marker
        # on every start, so an origin a root-run relay once filled stays
        # unusable after a non-recursive chown of the directory alone.
        ORIGIN_MARKER="${ORIGIN_ABS}/.bilbycast-origin"
        if ! runuser -u "${SERVICE_USER}" -- test -r "${PROBE_DIR}" -a -w "${PROBE_DIR}" -a -x "${PROBE_DIR}" 2>/dev/null \
           || { [[ -e "${ORIGIN_MARKER}" ]] \
                && ! runuser -u "${SERVICE_USER}" -- test -w "${ORIGIN_MARKER}" 2>/dev/null; }; then
            echo "WARNING: ${PROBE_DIR} (or its .bilbycast-origin marker) is not writable by" >&2
            echo "         ${SERVICE_USER}, so the viewer-distribution subsystem will stop at startup." >&2
            echo "         The relay keeps forwarding tunnels; viewers, the origin and DVR stay down. Fix with:" >&2
            if [[ "${PROBE_DIR}" == "${ORIGIN_ABS}" ]]; then
                echo "           chown -R ${SERVICE_USER}: ${ORIGIN_ABS}" >&2
            else
                echo "           install -d -o ${SERVICE_USER} -g ${SERVICE_USER} ${ORIGIN_ABS}" >&2
            fi
            echo >&2
        fi
    fi
fi

echo "Stopping ${SERVICE_NAME}…"
systemctl stop "${SERVICE_NAME}"

if [[ -e "${PREV_BACKUP}" ]]; then
    rm -f "${PREV_BACKUP}"
fi
cp "${BINARY_PATH}" "${PREV_BACKUP}"
mv -Tf "${NEW_STAGED}" "${BINARY_PATH}"

# ── The viewer portal, when this host runs one ────────────────────────
#
# Detected rather than flagged: an operator upgrading a relay is not choosing
# to leave its portal on an older binary, and version skew between the two is
# the kind nobody goes looking for. Silent when no portal is installed.
#
# Best-effort on purpose. The portal is not the data plane, so a portal that
# fails to swap must not roll the relay back — it is reported and left stopped,
# which is visible, rather than half-upgraded, which is not.
PORTAL_UNIT_NAME="bilbycast-portal"
PORTAL_BINARY=""
PORTAL_PREV=""
PORTAL_WAS_ACTIVE=0
PORTAL_UNIT_PREV=""

# >>> portal-unit-refresh (lifted verbatim by test-portal-install.sh — keep
# it self-contained: it may use only its argument and the variables above)
#
# The unit carries what a release needs from systemd — the users directory
# account sync writes, the fchown it keeps that file's group with — so a new
# binary under the old unit can fail where the new one would not. It is
# refreshed only where install-relay.sh put it, and only while it still runs
# what a packaged one runs: ExecStart=, User=, Group=, WorkingDirectory= and
# EnvironmentFile= lines exactly as this release's unit, or some earlier
# release's, carries them (`shipped` below; test-portal-install.sh fails until
# a release that changes one of them adds its set there — otherwise that
# change would stop every installed unit from ever being refreshed again).
# A unit that differs there was written or edited by hand — a binary moved
# with PORTAL_ROOT, another config or token file — and the packaged one would
# start something else; like a unit of the operator's own elsewhere, it is
# theirs, and named. Other changes of their own to the packaged one belong in
# a drop-in (`systemctl edit bilbycast-portal`), which lives beside it in `.d/`
# and is kept; an edit to the file itself is replaced, and the replaced file
# is kept next to the binary.
refresh_portal_unit() {  # $1 = the unit the new tarball carries, or empty
    local new_unit="$1" installed="${SYSTEMD_UNIT_DIR}/${PORTAL_UNIT_NAME}.service" loaded why=""
    local runs='^(ExecStart|User|Group|WorkingDirectory|EnvironmentFile)=' ran packaged=0 set
    # Every set of those lines, in file order, that a release has shipped.
    local shipped=(
'User=bilbycast-portal
Group=bilbycast-portal
WorkingDirectory=/var/lib/bilbycast/portal
ExecStart=/opt/bilbycast/portal/bilbycast-portal --config /etc/bilbycast/portal.json
EnvironmentFile=/etc/bilbycast/portal.env'
    )
    if [[ -z "${new_unit}" ]]; then
        echo "  note: this tarball carries no ${PORTAL_UNIT_NAME}.service; the installed unit is left as it is" >&2
        return 0
    fi
    loaded="$(systemctl show --property=FragmentPath --value "${PORTAL_UNIT_NAME}" 2>/dev/null || true)"
    ran="$(grep -E "${runs}" "${installed}" 2>/dev/null || true)"
    [[ "${ran}" == "$(grep -E "${runs}" "${new_unit}")" ]] && packaged=1
    for set in "${shipped[@]}"; do [[ "${ran}" == "${set}" ]] && packaged=1; done
    if [[ "${loaded}" != "${installed}" ]]; then
        why="runs from '${loaded}', not the packaged ${installed}"
    elif (( ! packaged )); then
        why="runs from ${installed}, but its ExecStart=, User=, Group=,"$'\n'
        why+="         WorkingDirectory= or EnvironmentFile= is not the packaged unit's"
    fi
    if [[ -n "${why}" ]]; then
        echo "WARNING: ${PORTAL_UNIT_NAME} ${why}," >&2
        echo "         so its unit is left alone. This release's unit (packaging/${PORTAL_UNIT_NAME}.service" >&2
        echo "         in its tarball) adds what account sync needs: ReadWritePaths= on the users" >&2
        echo "         directory, and SystemCallFilter=@chown after any line denying @privileged." >&2
        return 0
    fi
    if cmp -s "${new_unit}" "${installed}"; then
        return 0
    fi
    # Best-effort like the rest of the portal's upgrade: a unit that cannot be
    # replaced leaves the portal on its old one, said, and the relay upgrade
    # goes on.
    if ! cp "${installed}" "${PORTAL_BINARY}.service.previous"; then
        echo "WARNING: could not keep a copy of ${installed}; its unit is left as it is." >&2
        return 0
    fi
    PORTAL_UNIT_PREV="${PORTAL_BINARY}.service.previous"
    if ! install -m 0644 "${new_unit}" "${installed}"; then
        cp -f "${PORTAL_UNIT_PREV}" "${installed}" || true
        PORTAL_UNIT_PREV=""
        echo "WARNING: could not replace ${installed}; the portal keeps its old unit." >&2
        return 0
    fi
    if ! systemctl daemon-reload; then
        echo "WARNING: systemctl daemon-reload failed; the portal starts under its old unit" >&2
        echo "         until systemd reloads." >&2
    fi
    echo "  ${PORTAL_UNIT_NAME}: unit file refreshed; drop-ins in ${installed}.d/ are kept,"
    echo "  and the one it replaced is at ${PORTAL_UNIT_PREV}"
}
# <<< portal-unit-refresh
if systemctl list-unit-files "${PORTAL_UNIT_NAME}.service" >/dev/null 2>&1 \
   && systemctl cat "${PORTAL_UNIT_NAME}" >/dev/null 2>&1; then
    PORTAL_EXEC="$(systemctl cat "${PORTAL_UNIT_NAME}" 2>/dev/null \
        | awk -F= '/^ExecStart=/ { sub(/^ExecStart=/, "", $0); print $0; exit }')"
    PORTAL_BINARY="$(awk '{ print $1 }' <<< "${PORTAL_EXEC}")"
    NEW_PORTAL="$(find staging -maxdepth 3 -name bilbycast-portal -type f | head -1)"

    if [[ -n "${PORTAL_BINARY}" && -x "${PORTAL_BINARY}" && -n "${NEW_PORTAL}" ]]; then
        echo "Upgrading ${PORTAL_UNIT_NAME} alongside the relay…"
        PORTAL_PREV="${PORTAL_BINARY}.previous"
        # Remember whether it was running, so the upgrade puts it back the way
        # it found it. An operator who stopped the portal deliberately — or who
        # installed it and has not finished configuring it — must not have it
        # started by a relay upgrade.
        PORTAL_WAS_ACTIVE=0
        if systemctl is-active --quiet "${PORTAL_UNIT_NAME}"; then
            PORTAL_WAS_ACTIVE=1
        fi
        systemctl stop "${PORTAL_UNIT_NAME}" || true
        cp "${PORTAL_BINARY}" "${PORTAL_PREV}"
        cp "${NEW_PORTAL}" "${PORTAL_BINARY}.new"
        chown "$(stat -c '%u:%g' "${PORTAL_BINARY}")" "${PORTAL_BINARY}.new"
        chmod "$(stat -c '%a' "${PORTAL_BINARY}")" "${PORTAL_BINARY}.new"
        mv -Tf "${PORTAL_BINARY}.new" "${PORTAL_BINARY}"
        refresh_portal_unit "$(find staging -maxdepth 4 -name "${PORTAL_UNIT_NAME}.service" -type f | head -1)"
        # A `mail` block that does not name `click_through` gets it on, and
        # the page it emails needs an Authelia rule this script cannot add.
        # Without `accounts` the portal asks for no links, so wraps none.
        # Report, never block — see the distribution notice above.
        if jq -e '.mail and .accounts and (.mail | has("click_through") | not)' \
            /etc/bilbycast/portal.json > /dev/null 2>&1; then
            echo
            echo "  This portal rewrites Authelia's mail, and password links now point"
            echo "  at its own /set-password page so a mail scanner cannot spend them."
            echo "  Authelia must let that page through before the portal's own rule:"
            echo "      - domain: '<portal host>'"
            echo "        resources: ['^/set-password([?].*)?\$']"
            echo "        policy: bypass"
            echo "  Without it the links land on the sign-in page. To keep emailing"
            echo "  Authelia's own link instead, set \"click_through\": false in mail."
            echo "  See docs/portal.md, \"The link is not sent for a scanner to open\"."
            echo
        fi
    elif [[ -n "${PORTAL_BINARY}" && -z "${NEW_PORTAL}" ]]; then
        echo "WARNING: ${PORTAL_UNIT_NAME} is installed but this tarball carries no" >&2
        echo "         portal binary — it ships in the distribution variant. The" >&2
        echo "         portal is left on its current version." >&2
    fi
fi

echo "Starting ${SERVICE_NAME}…"
# A unit that crash-looped before this upgrade may already be at its start
# limit (StartLimitBurst), and then refuses the start below outright.
systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
systemctl start "${SERVICE_NAME}"

# >>> api-token-reminder (the same in install-relay.sh and upgrade-relay.sh,
# lifted verbatim by test-portal-install.sh, which checks that — keep it
# self-contained: it may use only its arguments)
#
# A relay with no api_token names no tunnel and no edge on its REST API to a
# caller off its host. Up to v0.21.0 it named them to anyone, and before
# install-relay.sh generated a token no install set one unless asked, so a
# relay given a new binary over a relay.json it keeps is the one likely to
# have none. The config is the operator's: this says so once the relay
# answers /health and writes nothing. Report, never block — a relay.json jq
# cannot read says nothing here.
remind_api_token() {  # $1 = relay.json, $2 = the service
    if jq -e '(.api_token // "") == ""' "$1" > /dev/null 2>&1; then
        echo
        echo "  $1 has no api_token. A relay after v0.21.0 answers its REST API's"
        echo "  tunnel, native-UDP session and edge listings only on this host, and"
        echo "  leaves its per-tunnel series out of /metrics for any other caller. To"
        echo "  read them from elsewhere, add an api_token of 32-128 characters to"
        echo "  $1 —"
        echo "      od -An -N32 -tx1 /dev/urandom | tr -d ' \\n'"
        echo "  makes one — then: systemctl restart $2"
        echo "  Send it as 'Authorization: Bearer <token>' to every route but /health."
    fi
}
# <<< api-token-reminder

# ── Health check + auto-rollback ──────────────────────────────────────
# The portal comes back after the relay, and only if the relay stays up: it
# reads nothing from the relay, but bringing it up beside a relay that is about
# to be rolled back would leave the pair mismatched for the rollback window.
echo "Waiting up to ${HEALTH_TIMEOUT}s for ${HEALTH_URL}…"
HEALTHY=0
for _ in $(seq 1 "${HEALTH_TIMEOUT}"); do
    if systemctl is-active --quiet "${SERVICE_NAME}"; then
        if curl -fsS --max-time 3 "${HEALTH_URL}" > /dev/null 2>&1; then
            HEALTHY=1
            break
        fi
    fi
    sleep 1
done

if [[ "${HEALTHY}" -eq 1 ]]; then
    # The relay held. Bring the portal back on the new binary.
    if [[ -n "${PORTAL_PREV}" && "${PORTAL_WAS_ACTIVE}" -eq 0 ]]; then
        echo "  ${PORTAL_UNIT_NAME}: binary upgraded, left stopped (it was not running)"
    elif [[ -n "${PORTAL_PREV}" ]]; then
        systemctl start "${PORTAL_UNIT_NAME}" || true
        if systemctl is-active --quiet "${PORTAL_UNIT_NAME}"; then
            echo "  ${PORTAL_UNIT_NAME}: upgraded and running"
        else
            # Said loudly and left stopped rather than rolled back: the portal
            # is not the data plane, and a viewer seeing nothing is a smaller
            # failure than putting the relay back a version to rescue it.
            echo "WARNING: ${PORTAL_UNIT_NAME} did not come back. Previous binary is at" >&2
            echo "         ${PORTAL_PREV}. The relay is fine; viewers cannot sign in." >&2
            echo "         journalctl -u ${PORTAL_UNIT_NAME} -e" >&2
        fi
    fi

    NEW_RUNNING="$("${BINARY_PATH}" --version 2>/dev/null | awk '{ print $NF }' || echo unknown)"

    # /health answers as soon as the REST API is up, which can be well
    # before the optional subsystems have failed to start: `distribution`
    # appears only once the origin has adopted the previous run's DVR window,
    # and its listeners bind after that. So wait for its first report (up to
    # the health timeout), then give the binds a moment and read again. A
    # stopped subsystem does not fail the upgrade — the forwarder is healthy,
    # and putting the old binary back would not fix a directory or a port —
    # but it is said loudly (relay#15).
    EXPECT_DIST=0
    if [[ "$(detect_installed_variant "${BINARY_PATH}")" != "default" ]] \
       && ! jq -e '.distribution.enabled == false' /etc/bilbycast/relay.json > /dev/null 2>&1; then
        EXPECT_DIST=1
    fi
    sleep 2
    HEALTH_BODY="$(curl -fsS --max-time 3 "${HEALTH_URL}" 2>/dev/null || true)"
    if [[ "${EXPECT_DIST}" -eq 1 ]]; then
        for _ in $(seq 1 "${HEALTH_TIMEOUT}"); do
            if [[ -n "$(jq -r '.distribution // empty' <<< "${HEALTH_BODY}" 2>/dev/null || true)" ]]; then
                sleep 2
                HEALTH_BODY="$(curl -fsS --max-time 3 "${HEALTH_URL}" 2>/dev/null || true)"
                break
            fi
            sleep 1
            HEALTH_BODY="$(curl -fsS --max-time 3 "${HEALTH_URL}" 2>/dev/null || true)"
        done
    fi
    if [[ "$(jq -r '.distribution // empty' <<< "${HEALTH_BODY}" 2>/dev/null || true)" == "stopped" ]]; then
        echo "WARNING: the relay is forwarding, but its viewer-distribution subsystem stopped." >&2
        echo "         The reason is in: journalctl -u ${SERVICE_NAME} -e | grep 'stopped:'" >&2
        echo "         Fix the cause and restart: systemctl restart ${SERVICE_NAME}" >&2
    fi
    if [[ "$(jq -r '.udp_relay // empty' <<< "${HEALTH_BODY}" 2>/dev/null || true)" == "stopped" ]]; then
        echo "WARNING: the relay is forwarding QUIC tunnels, but its native-UDP plane is not" >&2
        echo "         running; the relay keeps retrying the bind. The reason is in:" >&2
        echo "         journalctl -u ${SERVICE_NAME} -e | grep 'plane stopped:'" >&2
    fi
    remind_api_token /etc/bilbycast/relay.json "${SERVICE_NAME}"
    echo
    echo "── Upgrade complete ──"
    echo "  ${CURRENT_VERSION}  →  ${NEW_RUNNING}"
    echo "  Previous binary preserved at: ${PREV_BACKUP}"
    echo "  Logs: journalctl -u ${SERVICE_NAME} -e"
    exit 0
fi

echo
echo "Health check did not pass within ${HEALTH_TIMEOUT}s." >&2

if [[ "${ROLLBACK}" -ne 1 ]]; then
    echo "--no-rollback set; leaving the new binary in place. Investigate:" >&2
    echo "  journalctl -u ${SERVICE_NAME} -e" >&2
    exit 1
fi

echo "Rolling back to previous binary…" >&2
systemctl stop "${SERVICE_NAME}" || true
mv -Tf "${PREV_BACKUP}" "${BINARY_PATH}"
# A new binary that crash-looped through the health window has used up the
# unit's start limit (RestartSec=3, StartLimitBurst=10), and systemd then
# refuses this start with "start of the service was attempted too often" —
# which on 2026-09-22 left the relay down until a manual reset-failed.
systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
systemctl start "${SERVICE_NAME}"
# Roll the portal back with it, so the pair never straddles a version, and
# leave it running only if it was.
if [[ -n "${PORTAL_PREV}" && -e "${PORTAL_PREV}" ]]; then
    echo "Rolling the portal back too…"
    mv -Tf "${PORTAL_PREV}" "${PORTAL_BINARY}"
    if [[ -n "${PORTAL_UNIT_PREV}" && -e "${PORTAL_UNIT_PREV}" ]]; then
        mv -Tf "${PORTAL_UNIT_PREV}" "${SYSTEMD_UNIT_DIR}/${PORTAL_UNIT_NAME}.service"
        systemctl daemon-reload || true
    fi
    if [[ "${PORTAL_WAS_ACTIVE}" -eq 1 ]]; then
        systemctl start "${PORTAL_UNIT_NAME}" || true
    fi
fi

echo "Waiting up to ${HEALTH_TIMEOUT}s for rollback to come up…" >&2
for _ in $(seq 1 "${HEALTH_TIMEOUT}"); do
    if systemctl is-active --quiet "${SERVICE_NAME}"; then
        if curl -fsS --max-time 3 "${HEALTH_URL}" > /dev/null 2>&1; then
            echo "Rollback healthy. Original ${CURRENT_VERSION} is back online." >&2
            exit 1
        fi
    fi
    sleep 1
done

echo "Rollback did not become healthy either. Manual intervention required:" >&2
echo "  systemctl status ${SERVICE_NAME}" >&2
echo "  journalctl -u ${SERVICE_NAME} -e" >&2
exit 2
