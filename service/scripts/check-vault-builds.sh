#!/usr/bin/env bash
# Compares internal/vaultmek/vaultbuilds.json with the published vault releases:
# each build must be what a full (not draft, not prerelease) release states.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=Privasys/enclave-vaults
bad=0 n=0
while IFS=$'\t' read -r platform asset release mrenclave; do
	n=$((n + 1))
	state=$(gh api "repos/$repo/releases/tags/$release" --jq '"\(.draft) \(.prerelease)"')
	got=$(curl -fsSL --retry 3 "https://github.com/$repo/releases/download/$release/$asset" | tr -d '[:space:]')
	if [ "$state" = "false false" ] && [ "$got" = "$mrenclave" ]; then
		echo "ok   $platform $release"
	else
		echo "BAD  $platform $release: listed $mrenclave, published $got (draft prerelease: $state)"
		bad=1
	fi
done < <(jq -r '.platforms[] | . as $p | .builds[] | [$p.name, $p.asset, .release, .mrenclave] | @tsv' internal/vaultmek/vaultbuilds.json | tr -d '\r')
[ "$n" -gt 0 ] || { echo "no builds listed"; exit 1; }
exit "$bad"
