"""Unit tests for the LZ mirror post-renderer (ADR-0007). No cluster, no cloud."""
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("rewrite", pathlib.Path(__file__).with_name("rewrite.py"))
rw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rw)

P = "123456789012.dkr.ecr.us-east-1.amazonaws.com/netseg/mirror"


class Rewrite(unittest.TestCase):
    def test_registry_hosts_move_under_the_mirror_and_keep_digests(self):
        out = rw.rewrite("image: quay.io/cilium/cilium:v1.20.4@sha256:ab\n", P)
        self.assertEqual(out, f"image: {P}/quay.io/cilium/cilium:v1.20.4@sha256:ab\n")

    def test_operator_flags_are_rewritten(self):
        out = rw.rewrite("- --prometheus-config-reloader=quay.io/prometheus-operator/x:v1\n", P)
        self.assertIn(f"={P}/quay.io/prometheus-operator/x:v1", out)

    def test_urls_are_left_alone(self):
        self.assertEqual(rw.rewrite("url: https://quay.io/foo\n", P), "url: https://quay.io/foo\n")

    def test_bare_docker_hub_names_are_qualified(self):
        self.assertEqual(rw.rewrite("image: curlimages/curl\n", P), f"image: {P}/docker.io/curlimages/curl\n")
        self.assertEqual(rw.rewrite('  - image: "postgres:17"\n', P), f'  - image: "{P}/docker.io/library/postgres:17"\n')

    def test_idempotent(self):
        once = rw.rewrite("image: ghcr.io/a/b:1\nimage: busybox:1\n", P)
        self.assertEqual(rw.rewrite(once, P), once)

    def test_crd_schema_keys_are_not_images(self):
        crd = "image:\n  description: The image\n  type: string\n"
        self.assertEqual(rw.rewrite(crd, P), crd)

    def test_normalize(self):
        self.assertEqual(rw.normalize("redis"), "docker.io/library/redis")
        self.assertEqual(rw.normalize("grafana/k6:2"), "docker.io/grafana/k6:2")
        self.assertEqual(rw.normalize("quay.io/a/b:1"), "quay.io/a/b:1")
        self.assertEqual(rw.normalize("localhost:5000/a"), "localhost:5000/a")


if __name__ == "__main__":
    unittest.main()
