#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# check-environment.sh: stop a release run when a GitHub environment that
# guards it is not set up safely. The workflow cannot enforce these two
# settings, so the job reads them first, before any secret of the
# environment is used:
#   - a required reviewer: without one, anyone with write access could
#     start a release run from an existing tag;
#   - the deployment rule "tags v* only", and no other rule: without it, a
#     branch run could use the environment and its secrets.
# appliance-build.yml runs it for the environment release (the signing
# key) and release-upload (the Google Cloud sign-in). The job's read-only
# token can read both settings of this public repository.
#
# Usage: check-environment.sh <environment>   (GH_TOKEN, GITHUB_REPOSITORY)
# Exit codes: 0 set up safely; 1 not; 2 wrong usage.

set -euo pipefail

(($# == 1)) || { echo "usage: check-environment.sh <environment>" >&2; exit 2; }
environment=$1
api="repos/${GITHUB_REPOSITORY}/environments/${environment}"
if ! settings=$(gh api "${api}"); then
  echo "::error::Cannot read the environment ${environment}. Ask the release owner to check it in the repository settings."
  exit 1
fi
reviewers=$(jq '[.protection_rules[]? | select(.type == "required_reviewers") | .reviewers[]?] | length' <<<"${settings}")
if [[ "${reviewers}" -lt 1 ]]; then
  echo "::error::The environment ${environment} has no required reviewer. Ask the release owner to add the release owner and the backup person as required reviewers."
  exit 1
fi
if [[ "$(jq -r '.deployment_branch_policy.custom_branch_policies // false' <<<"${settings}")" != "true" ]]; then
  echo "::error::The environment ${environment} has no tag rule. Ask the release owner to allow tags v* only."
  exit 1
fi
if ! policies=$(gh api --paginate "${api}/deployment-branch-policies" --jq '.branch_policies[]'); then
  echo "::error::Cannot read the tag rule of the environment ${environment}. Ask the release owner to check it in the repository settings."
  exit 1
fi
# Exactly one rule: the tag rule v*. Any other rule lets more refs in.
if [[ "$(jq -s 'length == 1 and .[0].type == "tag" and .[0].name == "v*"' <<<"${policies}")" != "true" ]]; then
  echo "::error::The environment ${environment} must allow tags v* only. Ask the release owner to fix its deployment rule."
  exit 1
fi
echo "The environment ${environment} has a required reviewer and allows tags v* only."
