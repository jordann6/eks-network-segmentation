#!/usr/bin/env python3
"""Helm post-renderer for LZ mode (ADR-0007): point every third-party image at
the ECR mirror. Rendered manifests arrive on stdin and leave on stdout.

LZ_MIRROR_REGISTRY is the mirror prefix (terraform output mirror_registry), for
example 123456789012.dkr.ecr.us-east-1.amazonaws.com/netseg/mirror. A
reference keeps its registry host as the first path segment under that prefix,
so quay.io/cilium/cilium:v1.20.4@sha256:... becomes
<prefix>/quay.io/cilium/cilium:v1.20.4@sha256:... and the digest still pins it
(make eks-lz-mirror copies whole indexes, so digests are unchanged).

Registry hosts are rewritten anywhere they start a token, which also covers
operator flags such as --prometheus-config-reloader=quay.io/... A host inside a
URL (https://quay.io/...) is left alone. Bare Docker Hub names on an image: line
(curlimages/curl, postgres:17) gain docker.io/ and, for official images, library/.
"""
import os
import re
import sys

REGISTRIES = ["docker.io", "quay.io", "ghcr.io", "registry.k8s.io", "reg.kyverno.io",
              "public.ecr.aws", "ecr-public.aws.com"]


def normalize(ref: str) -> str:
    """Fully qualify a bare Docker Hub reference; anything with a registry host is unchanged."""
    if "/" not in ref:
        return f"docker.io/library/{ref}"
    first = ref.split("/", 1)[0]
    if "." in first or ":" in first or first == "localhost":
        return ref
    return f"docker.io/{ref}"


def rewrite(text: str, prefix: str) -> str:
    hosts = "|".join(re.escape(r) for r in REGISTRIES)
    text = re.sub(rf"(?<![\w./-])({hosts})/", rf"{prefix}/\1/", text)

    def bare(m: re.Match) -> str:
        lead, quote, ref = m.group(1), m.group(2), m.group(3)
        full = normalize(ref)
        if ref.startswith(prefix) or full == ref:
            return m.group(0)
        return f"{lead}{quote}{prefix}/{full}"

    return re.sub(r"^([ \t]*-?[ \t]*image:[ \t]*)([\"']?)([A-Za-z0-9][\w./:@-]*)", bare, text, flags=re.M)


def main() -> int:
    prefix = os.environ.get("LZ_MIRROR_REGISTRY", "").rstrip("/")
    if not re.fullmatch(r"\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com/[\w./-]+", prefix):
        print("netseg-lz-mirror: set LZ_MIRROR_REGISTRY to the mirror_registry output", file=sys.stderr)
        return 1
    sys.stdout.write(rewrite(sys.stdin.read(), prefix))
    return 0


if __name__ == "__main__":
    sys.exit(main())
