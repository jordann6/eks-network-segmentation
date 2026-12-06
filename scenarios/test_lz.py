"""Tests for LZ mode (ADR-0007): the cluster runs behind the AWS landing zone's
egress firewall. These pin that the internet row is retargeted to an
allowlisted host only in LZ mode, the firewall row exists only in LZ mode and
stays out of the matrix, and the firewall is credited only with a FORWARDED
flow (pod policy let it out) and no response.
"""
import unittest

import run
from run import classify, evidence_for


class FakePF:
    def __init__(self, stdout="000"):
        self.cmds, self.stdout = [], stdout

    def rce(self, cmd):
        self.cmds.append(cmd)
        return {"rc": 0, "stdout": self.stdout}


def world(verdict, reason="", ns="frontend", pod="frontend-abc"):
    return {"verdict": verdict, "drop_reason_desc": reason,
            "source": {"namespace": ns, "pod_name": pod,
                       "labels": [f"k8s:io.kubernetes.pod.namespace={ns}"]},
            "destination": {"labels": ["reserved:world"]},
            "l4": {"TCP": {"destination_port": 443}},
            "time": "2026-12-05T00:00:01Z"}


RES = {"healthy": True, "reached": False, "dst": "world", "client": {"rc": 0, "http_code": "000"},
       "window": ["2026-12-05T00:00:00Z", "2026-12-05T00:00:02Z"]}


class TestNetworkSelection(unittest.TestCase):
    def tearDown(self):
        run.set_network("standalone")

    def test_standalone_is_unchanged(self):
        run.set_network("standalone")
        ids = [r[0] for r in run.SCENARIOS]
        self.assertNotIn("lz-firewall", ids)
        title = next(r[1] for r in run.SCENARIOS if r[0] == "internet-egress")
        self.assertIn("example.com", title)

    def test_lz_adds_the_firewall_row_outside_the_matrix(self):
        run.set_network("lz")
        row = next(r for r in run.SCENARIOS if r[0] == "lz-firewall")
        self.assertFalse(row[4])
        self.assertEqual(row[5:], ("Denied", "Denied"))
        title = next(r[1] for r in run.SCENARIOS if r[0] == "internet-egress")
        self.assertIn("checkip.amazonaws.com", title)

    def test_idempotent(self):
        run.set_network("lz")
        run.set_network("lz")
        self.assertEqual([r[0] for r in run.SCENARIOS].count("lz-firewall"), 1)

    def test_probe_targets(self):
        run.set_network("lz")
        pf = FakePF("200")
        run.Profile("baseline", "t", pf, None).p_internet_egress()
        run.Profile("baseline", "t", pf, None).p_lz_firewall()
        self.assertIn("https://checkip.amazonaws.com/", pf.cmds[0])
        self.assertIn("https://example.com/", pf.cmds[1])


class TestFirewallRow(unittest.TestCase):
    def test_baseline_held_needs_a_forwarded_flow(self):
        ev = evidence_for("lz-firewall", RES, [world("FORWARDED")])
        self.assertEqual(classify("lz-firewall", "lz-control", "LZ firewall", "baseline", RES, ev, None)[0], "held")

    def test_baseline_without_forwarded_flow_is_an_error(self):
        self.assertEqual(classify("lz-firewall", "lz-control", "LZ firewall", "baseline", RES, [], None)[0], "error")

    def test_reached_is_a_firewall_failure(self):
        res = dict(RES, reached=True)
        self.assertEqual(classify("lz-firewall", "lz-control", "LZ firewall", "baseline", res, [], None)[0], "exploitable")

    def test_hardened_policy_drop_still_holds(self):
        ev = evidence_for("lz-firewall", RES, [world("DROPPED", "POLICY_DENIED")])
        self.assertEqual(classify("lz-firewall", "lz-control", "LZ firewall", "hardened", RES, ev, "held")[0], "held")

    def test_another_pod_is_not_evidence(self):
        ev = evidence_for("lz-firewall", RES, [world("FORWARDED", ns="backend", pod="api-x")])
        self.assertEqual(ev, [])

    def test_display(self):
        self.assertEqual(run.display("lz-control", "held", "Denied", RES), "Denied")


if __name__ == "__main__":
    unittest.main()
