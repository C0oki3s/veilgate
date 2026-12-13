#!/usr/bin/env bash
# Checks for scripts/install.sh that run without root, systemd or a network.
# Run from the repository root: bash scripts/test-install.sh
set -euo pipefail

SCRIPT="scripts/install.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }

bash -n "$SCRIPT" || fail "install.sh has a syntax error"

# The old well-known admin password must not be advertised.
if grep -q 'Password: ${BOLD}veilgate' "$SCRIPT"; then
  fail "install.sh still prints the old default admin password"
fi

# The admin UI must default to localhost.
grep -q '^ADMIN_LISTEN="127.0.0.1:8888"' "$SCRIPT" || fail "admin UI default is not 127.0.0.1:8888"

# --help must work without root.
bash "$SCRIPT" --help >/dev/null || fail "--help exited non-zero"

# admin_one_time_password must pull the password out of the admin log.
fn="$(sed -n '/^admin_one_time_password() {/,/^}/p' "$SCRIPT")"
[[ -n "$fn" ]] || fail "admin_one_time_password not found"
check_otp() {
  local log="$1" want="$2" got
  got="$(
    journalctl() { printf '%s\n' "$log"; }
    sleep() { :; }
    eval "$fn"
    ADMIN_STARTED_AT="2026-01-01 00:00:00"
    admin_one_time_password
  )"
  [[ "$got" == "$want" ]] || fail "one-time password: want '$want', got '$got'"
}
check_otp 'admin: 🔑 FIRST RUN — created user "admin" with one-time password "Ab3_x-Yz9QwErTyU12". Sign in and choose a new password' "Ab3_x-Yz9QwErTyU12"
check_otp 'admin: 🔑 UPGRADE — user "admin" still had the old default password; replaced it with one-time password "zZ9-kk". Sign in' "zZ9-kk"
check_otp 'admin: listening on 127.0.0.1:8888' ""

echo "install.sh checks passed"
