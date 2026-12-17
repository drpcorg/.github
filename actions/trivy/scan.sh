#!/usr/bin/env bash
#
# Runs Trivy for the drpcorg trivy action, checks the ignore file and writes
# the Markdown report to the job summary. Inputs come from the environment
# (see action.yml), results go to $GITHUB_OUTPUT.

set -euo pipefail

readonly MAX_ROWS=50
readonly MAX_IGNORE_DAYS=90
readonly POLICY_URL="https://github.com/drpcorg/.github/tree/main/actions/trivy#policy"

err() {
  echo "::error::$*" >&2
}

# Stops the scan: fails the step in gate mode, only warns in report mode.
abort() {
  if [[ "${GATE}" == "true" ]]; then
    err "$*"
    exit 1
  fi
  echo "::warning::$*" >&2
  echo "status=error" >> "${GITHUB_OUTPUT}"
  exit 0
}

# Prints a problem for every ignore entry without a valid exp: date.
check_ignorefile() {
  local file="$1" limit line entry exp
  limit="$(date -u -d "+${MAX_IGNORE_DAYS} days" +%F 2> /dev/null || date -u -v "+${MAX_IGNORE_DAYS}d" +%F)"
  { grep -nvE '^[[:space:]]*(#|$)' "${file}" || true; } | while IFS=: read -r line entry; do
    exp="$(grep -oE 'exp:[0-9]{4}-[0-9]{2}-[0-9]{2}' <<< "${entry}" | cut -d: -f2 || true)"
    if [[ -z "${exp}" ]]; then
      echo "::error file=${file},line=${line}::'${entry}' has no exp:YYYY-MM-DD date"
    elif [[ "${exp}" > "${limit}" ]]; then
      echo "::error file=${file},line=${line}::'${entry}' expires more than ${MAX_IGNORE_DAYS} days ahead (limit ${limit})"
    fi
  done
}

main() {
  if [[ "${SCAN_TYPE}" != "fs" && "${SCAN_TYPE}" != "image" ]]; then
    err "scan-type must be fs or image, got '${SCAN_TYPE}'"
    exit 1
  fi

  local key out ignore_errors="" fail=false
  key="$(printf '%s' "${NAME:-${TARGET%@sha256:*}}" | tr -c 'A-Za-z0-9._-' '-' | sed -E 's/^[-.]+//; s/-+$//' | cut -c1-80)"
  key="${key:-repo}"
  out="${RUNNER_TEMP}/trivy-${key}"
  {
    echo "key=${key}"
    echo "json=${out}.json"
    echo "sarif=${out}.sarif"
    echo "md=${out}.md"
  } >> "${GITHUB_OUTPUT}"

  local args=(--format json --output "${out}.json" --severity "${SEVERITY}"
    --scanners vuln --timeout 15m --no-progress --exit-code 0)
  if [[ -f "${IGNOREFILE}" ]]; then
    args+=(--ignorefile "${IGNOREFILE}")
    ignore_errors="$(check_ignorefile "${IGNOREFILE}")"
    if [[ -n "${ignore_errors}" ]]; then
      echo "${ignore_errors}"
    fi
  fi
  if [[ -n "${SKIP_DIRS}" ]]; then
    args+=(--skip-dirs "${SKIP_DIRS}")
  fi

  if ! command -v trivy > /dev/null; then
    abort "Trivy is not installed: the setup-trivy step failed"
  fi
  if ! trivy "${SCAN_TYPE}" "${args[@]}" "${TARGET}"; then
    abort "Trivy could not scan ${TARGET}"
  fi

  local total fixable
  read -r total fixable < <(jq -r '
    [.Results[]? | .Target as $t | .Vulnerabilities[]?
      | [.VulnerabilityID, .PkgName, (.InstalledVersion // ""), $t, (.FixedVersion // "")]]
    | unique_by(.[0:4])
    | [length, (map(select(.[4] != "")) | length)]
    | @tsv' "${out}.json")

  jq -r -f "${GITHUB_ACTION_PATH}/report.jq" \
    --arg key "${key}" \
    --arg title "${NAME:-${TARGET}}" \
    --arg severity "${SEVERITY}" \
    --arg gate "${GATE}" \
    --arg ignorefile "${IGNOREFILE}" \
    --arg ignore_errors "$([[ -n "${ignore_errors}" ]] && echo true || echo false)" \
    --arg policy "${POLICY_URL}" \
    --argjson max "${MAX_ROWS}" \
    "${out}.json" > "${out}.md"
  cat "${out}.md" >> "${GITHUB_STEP_SUMMARY}"

  if ! trivy convert --format sarif --output "${out}.sarif" "${out}.json"; then
    echo "::warning::Trivy could not convert the report to SARIF" >&2
  fi

  if ((fixable > 0)); then
    echo "::warning::Trivy: ${fixable} fixable ${SEVERITY} finding(s) in ${NAME:-${TARGET}}" >&2
  fi
  if [[ "${GATE}" == "true" ]] && { ((fixable > 0)) || [[ -n "${ignore_errors}" ]]; }; then
    fail=true
  fi

  {
    echo "status=ok"
    echo "total=${total}"
    echo "fixable=${fixable}"
    echo "fail=${fail}"
  } >> "${GITHUB_OUTPUT}"
}

main "$@"
