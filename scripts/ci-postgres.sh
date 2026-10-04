#!/usr/bin/env bash
# Throwaway PostgreSQL cluster for CI / local test runs.
#
# Starts a private cluster in a scratch directory where we are the superuser.
# Socket-only (no TCP), fsync off (data is disposable), two databases:
# django_events (default) and django_events_event (the dedicated audit DB the
# split-settings harness exercises).
#
# Usage:
#   scripts/ci-postgres.sh start > pg.env   # fails loudly if it cannot start
#   eval "$(cat pg.env)"                    # DATABASE_URL, EVENT_DATABASE_URL, …
#   ...run tests...
#   scripts/ci-postgres.sh stop
set -euo pipefail

PGSTATE="${CI_PG_STATE:-${PWD}/.ci-postgres-dir}"
DB_USER="${CI_PG_USER:-citest}"
DB_NAME="${CI_PG_DB:-django_events}"
EVENT_DB_NAME="${CI_PG_EVENT_DB:-django_events_event}"

find_pgbin() {
    if [[ -n "${PGBIN:-}" ]]; then
        echo "${PGBIN}"
        return
    fi
    local candidate
    for candidate in /usr/lib/postgresql/*/bin /opt/homebrew/opt/postgresql@*/bin /usr/local/pgsql/bin; do
        if [[ -x "${candidate}/initdb" ]]; then
            echo "${candidate}"
            return
        fi
    done
    if command -v initdb >/dev/null 2>&1; then
        dirname "$(command -v initdb)"
        return
    fi
    echo "No PostgreSQL server binaries found (initdb). Set PGBIN." >&2
    exit 1
}

start() {
    local bin pgdir pgdata pgsock pglog
    bin="$(find_pgbin)"

    stop >/dev/null 2>&1 || true
    pgdir="$(mktemp -d "${TMPDIR:-/tmp}/djev.XXXXXX")"
    pgdata="${pgdir}/d"
    pgsock="${pgdir}/s"
    pglog="${pgdir}/postgres.log"
    mkdir -p "${pgdata}" "${pgsock}"
    printf '%s\n' "${pgdir}" > "${PGSTATE}"

    "${bin}/initdb" -D "${pgdata}" -U "${DB_USER}" --auth=trust -E UTF8 \
        --locale=C >/dev/null

    if ! "${bin}/pg_ctl" -D "${pgdata}" -l "${pglog}" -w -t 60 \
        -o "-k ${pgsock} -c listen_addresses= -c fsync=off -c full_page_writes=off -c synchronous_commit=off" \
        start >/dev/null; then
        echo "CI PostgreSQL failed to start:" >&2
        tail -20 "${pglog}" >&2 || true
        exit 1
    fi

    "${bin}/createdb" -h "${pgsock}" -U "${DB_USER}" "${DB_NAME}"
    "${bin}/createdb" -h "${pgsock}" -U "${DB_USER}" "${EVENT_DB_NAME}"

    echo "export DATABASE_URL='postgres://${DB_USER}@/${DB_NAME}?host=${pgsock}'"
    echo "export EVENT_DATABASE_URL='postgres://${DB_USER}@/${EVENT_DB_NAME}?host=${pgsock}'"
    echo "export EVENT_MIGRATE_DATABASE_URL='postgres://${DB_USER}@/${EVENT_DB_NAME}?host=${pgsock}'"
}

stop() {
    local bin pgdir
    bin="$(find_pgbin)"
    [[ -f "${PGSTATE}" ]] || return 0
    pgdir="$(cat "${PGSTATE}")"
    if [[ -n "${pgdir}" && -d "${pgdir}/d" ]]; then
        "${bin}/pg_ctl" -D "${pgdir}/d" -m immediate -w -t 30 stop >/dev/null 2>&1 || true
    fi
    [[ -n "${pgdir}" ]] && rm -rf "${pgdir}"
    rm -f "${PGSTATE}"
}

case "${1:-start}" in
    start) start ;;
    stop)  stop ;;
    *) echo "Usage: $0 [start|stop]" >&2; exit 1 ;;
esac
