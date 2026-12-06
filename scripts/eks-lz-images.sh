#!/usr/bin/env bash
# eks-lz-images.sh: the third-party image inventory for LZ mode (ADR-0007).
# Renders the pinned Cilium chart with the EKS values and writes every image
# reference to infra/lz/mirror-images.txt, which Terraform turns into ECR
# mirror repositories and eks-lz-mirror.sh copies. No credentials; needs the
# network to fetch the chart. CHECK=1 only diffs against the committed list.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
: "${CILIUM_VERSION:?run through make}"
out="infra/lz/mirror-images.txt"
new="$(mktemp)"
trap 'rm -f "$new"' EXIT

helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
{
	echo "# Written by make eks-lz-images. Do not edit by hand."
	helm template cilium cilium/cilium --version "$CILIUM_VERSION" \
		-f cilium/values-common.yaml -f cilium/values-eks.yaml |
		grep -oE '(quay\.io|docker\.io|ghcr\.io|registry\.k8s\.io)/[A-Za-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?' |
		sort -u
} >"$new"
if [[ "${CHECK:-0}" == "1" ]]; then
	diff -u "$out" "$new" || { echo "eks-lz-images: $out is stale; run make eks-lz-images" >&2; exit 1; }
	echo "eks-lz-images: $out is current"
else
	cp "$new" "$out"
	echo "eks-lz-images: wrote $out ($(($(wc -l <"$out") - 1)) images)"
fi
