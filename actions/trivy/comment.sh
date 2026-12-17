#!/usr/bin/env bash
#
# Creates or updates the Trivy comment on the pull request. One comment per
# scan key; a clean scan only updates an existing comment, never adds one.

set -euo pipefail

main() {
  local marker="<!-- trivy:${KEY} -->" id payload api="repos/${GITHUB_REPOSITORY}/issues"

  if ! id="$(gh api --paginate "${api}/${PR}/comments" \
    --jq ".[] | select(.body | startswith(\"${marker}\")) | .id" | tail -n 1)"; then
    echo "::warning::Cannot read pull request comments: the job needs pull-requests: write" >&2
    exit 0
  fi
  if [[ -z "${id}" && "${TOTAL}" == "0" ]]; then
    exit 0
  fi

  payload="$(jq -n --rawfile body "${REPORT}" '{body: $body}')"
  if [[ -n "${id}" ]]; then
    gh api -X PATCH "${api}/comments/${id}" --input - <<< "${payload}" > /dev/null \
      || echo "::warning::Cannot update the Trivy comment" >&2
  else
    gh api "${api}/${PR}/comments" --input - <<< "${payload}" > /dev/null \
      || echo "::warning::Cannot comment: the job needs pull-requests: write" >&2
  fi
}

main "$@"
