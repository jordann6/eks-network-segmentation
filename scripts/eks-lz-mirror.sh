#!/usr/bin/env bash
# eks-lz-mirror.sh: copy every third-party image netseg runs into the ECR
# mirror, LZ mode only (ADR-0007). Run by the operator after the apply.
#
# The LZ firewall allows .amazonaws.com and nothing else, so nodes can pull
# from ECR but not from quay.io, ghcr.io, docker.io or registry.k8s.io. This
# copies from the operator machine instead, anonymously, so no upstream
# credentials and no pull-through cache rules are needed, and nothing depends
# on how a cache's first pull is routed (the AWS docs disagree, ADR-0007 V2).
#
# crane copies the whole index (every platform and its referrers), so a
# reference pinned by digest still resolves to the same digest in ECR; that is
# checked after each copy. Repositories are IMMUTABLE, so a tag already there is
# skipped. Idempotent.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
: "${AWS_PROFILE:?set AWS_PROFILE to the lab (prod) account}"
command -v crane >/dev/null || { echo "eks-lz-mirror: needs crane" >&2; exit 1; }

out() { terraform -chdir="$root/infra" output -raw "$1"; }
[[ "$(out network_mode)" == "lz" ]] || { echo "eks-lz-mirror: the stack is not in LZ mode" >&2; exit 1; }
prefix="$(out mirror_registry)"
region="$(out region)"
registry="${prefix%%/*}"
export AWS_REGION="$region"

aws ecr get-login-password | crane auth login "$registry" --username AWS --password-stdin >/dev/null

copied=0 skipped=0
while read -r ref; do
	[[ -z "$ref" || "$ref" == \#* ]] && continue
	digest=""
	[[ "$ref" == *@sha256:* ]] && digest="${ref##*@}"
	tagged="${ref%@*}" # repo:tag
	dst="$prefix/$tagged"
	if have="$(crane digest "$dst" 2>/dev/null)"; then
		[[ -z "$digest" || "$have" == "$digest" ]] || {
			echo "eks-lz-mirror: $dst is $have, the pin is $digest" >&2
			exit 1
		}
		skipped=$((skipped + 1))
		continue
	fi
	echo "  $tagged"
	crane copy "$ref" "$dst" >/dev/null
	if [[ -n "$digest" ]]; then
		got="$(crane digest "$dst")"
		[[ "$got" == "$digest" ]] || { echo "eks-lz-mirror: $dst copied as $got, want $digest" >&2; exit 1; }
	fi
	copied=$((copied + 1))
done <"$root/infra/lz/mirror-images.txt"
echo "eks-lz-mirror: $copied copied, $skipped already there (prefix $prefix)"
