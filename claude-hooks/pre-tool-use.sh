#!/usr/bin/env bash
set -euo pipefail

payload="$(cat)"

read_json_field() {
  local field="$1"
  PAYLOAD="$payload" FIELD="$field" python3 - <<'PY'
import json
import os

try:
    data = json.loads(os.environ.get("PAYLOAD", "{}"))
except json.JSONDecodeError:
    data = {}

value = data
for key in os.environ["FIELD"].split("."):
    value = value.get(key, "") if isinstance(value, dict) else ""
print(value if isinstance(value, str) else "")
PY
}

tool_name="$(read_json_field tool_name)"
file_path="$(read_json_field tool_input.file_path)"
[ -n "$file_path" ] || file_path="$(read_json_field tool_input.path)"
command_text="$(read_json_field tool_input.command)"

is_hosted_ci_path() {
  local path="${1#./}"
  case "$path" in
    .github/workflows/*|*/.github/workflows/*|.circleci/*|*/.circleci/*|\
    .buildkite/*|*/.buildkite/*|.gitlab-ci.yml|*/.gitlab-ci.yml|\
    azure-pipelines.yml|*/azure-pipelines.yml|Jenkinsfile|*/Jenkinsfile|\
    .drone.yml|*/.drone.yml|bitbucket-pipelines.yml|*/bitbucket-pipelines.yml)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

case "$tool_name" in
  Write|Edit|MultiEdit|write_file|edit_file)
    if is_hosted_ci_path "$file_path"; then
      echo "BLOCKED: Redoubt forbids hosted-CI files ($file_path). Use ./scripts/check-local.sh." >&2
      exit 2
    fi
    ;;
esac

if [[ "$tool_name" == "Bash" || "$tool_name" == "run_terminal_command" ]]; then
  if printf '%s' "$command_text" | grep -Eqi \
    'gh[[:space:]]+workflow[[:space:]]+(enable|run)|actions/permissions.*(PUT|PATCH|--method)|pages.*(create|enable)'; then
    echo "BLOCKED: Redoubt forbids enabling GitHub Actions, hosted workflows, or Pages." >&2
    exit 2
  fi
fi

exit 0
