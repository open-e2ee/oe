#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "$0")/.." && pwd)
temp_base=${TMPDIR:-/tmp}
temp_base=${temp_base%/}
test_root=$(mktemp -d "$temp_base/oe-homebrew.XXXXXX")
tap_name="open-e2ee/oe-local-$$"
# Keep formula trust in this fixture's temporary configuration.
export XDG_CONFIG_HOME="$test_root/config"

cleanup() {
  brew uninstall --formula --force --ignore-dependencies "$tap_name/oe" >/dev/null 2>&1 || true
  brew untrust --formula "$tap_name/oe" >/dev/null 2>&1 || true
  brew untap --force "$tap_name" >/dev/null 2>&1 || true
  if [[ -n "$test_root" && "$test_root" == "$temp_base"/oe-homebrew.* ]]; then
    rm -r "$test_root"
  fi
}
trap cleanup EXIT

# Render the formula from the checksum manifest of a published release, as the
# release workflow does for the tap.
published_version=6.2.0
curl --fail --silent --show-error --location --max-time 60 \
  "https://github.com/open-e2ee/oe/releases/download/v$published_version/checksums.txt" \
  --output "$test_root/checksums.txt"

brew tap-new --no-git "$tap_name"
tap_root=$(brew --repository "$tap_name")
node "$repository_root/scripts/render-homebrew.mjs" "$published_version" \
  < "$test_root/checksums.txt" > "$tap_root/Formula/oe.rb"
brew trust --formula "$tap_name/oe"
HOMEBREW_NO_AUTO_UPDATE=1 brew audit --strict "$tap_name/oe"
HOMEBREW_NO_AUTO_UPDATE=1 brew fetch --force "$tap_name/oe"

HOMEBREW_NO_AUTO_UPDATE=1 brew install "$tap_name/oe"
brew test "$tap_name/oe"
published_binary="$(brew --prefix "$tap_name/oe")/bin/oe"
published_result=$("$published_binary" --json version)
ruby -rjson -e 'abort "unexpected oe version" unless JSON.parse(ARGV[0]).dig("data", "version") == ARGV[1]' "$published_result" "$published_version"
root_help=$(COLUMNS=80 "$published_binary" --agent no -h)
group_help=$(COLUMNS=80 "$published_binary" --agent no help project)
leaf_help=$(COLUMNS=80 "$published_binary" --agent no project usage --help)
for rendered in "$root_help" "$group_help" "$leaf_help"; do
  printf '%s\n' "$rendered" | awk 'length($0) > 80 { failed = 1 } END { exit failed }'
done
[[ "$root_help" == *"Global flags"* && "$root_help" == *"Exit codes"* && "$root_help" == *"Environment variables"* ]] || {
  echo "published root help is incomplete" >&2
  exit 1
}
[[ "$group_help" == *"oe project"* && "$leaf_help" == *"oe project usage"* ]] || {
  echo "published project help is incomplete" >&2
  exit 1
}
# Check the pinned release's machine-help schema without depending on the
# checkout's evolving command list.
ruby -rjson -ropen3 -e '
  { "help" => ["--json", "help"], "project" => ["--json", "project", "--help"] }.each do |name, args|
    output, error, status = Open3.capture3(ARGV[0], *args)
    abort "unexpected JSON help for #{name}: #{error}" unless status.success? && error.empty? && !output.include?("\e")
    event = JSON.parse(output)
    abort "invalid #{name} envelope" unless event["status"] == "ok" && event["command"] == name && event["message"].is_a?(String)
    data = event["data"]
    abort "invalid #{name} data" unless data.is_a?(Hash)
    if name == "help"
      abort "incomplete root help" unless data["aliases"].is_a?(Hash) && %w[commands globalFlags exitCodes environmentVariables].all? { |key| data[key].is_a?(Array) }
    else
      abort "incomplete project help" unless data["name"] == "project" && data["summary"].is_a?(String) && data["usage"].is_a?(Array) && data["aliases"].is_a?(Array)
    end
  end
' "$published_binary"
brew uninstall --formula --ignore-dependencies "$tap_name/oe"
