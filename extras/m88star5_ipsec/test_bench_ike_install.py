"""Offline checks for the two-gateway IKEv2 benchmark."""
from types import SimpleNamespace
import unittest

import bench_ike_install as bench


class Verification(unittest.TestCase):
    def test_remote_syntax(self):
        compile(bench.REMOTE, "gateway", "exec")
        self.assertIn("ike-ctl", bench.REMOTE)
        self.assertNotIn("swanctl", bench.REMOTE)
        with open(bench.__file__) as src:
            self.assertIn("use_hw_sym", src.read())

    def test_only_full_install_qualifies(self):
        a = SimpleNamespace(fake_kernel=False, no_spd=False, shared=False, total=100020)
        self.assertTrue(bench.result(a, True, 1)["target_met"])
        self.assertFalse(bench.result(a, True, 1.01)["target_met"])
        self.assertIsNone(bench.result(a, False, 0.5)["cps"])
        for flag in ("fake_kernel", "no_spd", "shared"):
            setattr(a, flag, True)
            self.assertFalse(bench.result(a, True, 0.5)["target_met"])
            setattr(a, flag, False)

    def test_hw_and_cleanup(self):
        report = dict(errors=[], rc=[0], remaining=[0]*7,
                      log=['shutdown stats mode=hw sm2[kg=11 kp=10 sign=1 verify=1] '
                           'tiers[hs4=23 sce=0 rot=0]'])
        self.assertTrue(bench.verify_shutdown(report, 1, 10))
        for change in (dict(errors=['queue full']), dict(rc=[1]), dict(remaining=[1]*7),
                       dict(log=[]), dict(log=report["log"]*2),
                       dict(log=[report["log"][0].replace("mode=hw", "mode=sw")])):
            self.assertFalse(bench.verify_shutdown({**report, **change}, 1, 10))

    def test_ring(self):
        line = "ike-ring enabled 1 queues 15 workers 2 sw_if 1 rx_ok 200040 rx_drop 0 tx_ok 200040 tx_drop 0"
        self.assertTrue(bench.verify_ring(line, 100020))
        self.assertFalse(bench.verify_ring(line, 100000))
        self.assertFalse(bench.verify_ring(line.replace('drop 0', 'drop 1'), 100020))

    def test_complete_exchange(self):
        for side in (0, 1):
            counters = {"invalid-spi": 0}
            for stage in ("ike-init", "ike-auth"):
                for direction in ("in", "out"):
                    req = 10 if direction == ("out" if side else "in") else 0
                    counters[f"{stage}-{direction}-req"] = req
                    counters[f"{stage}-{direction}-resp"] = 10 - req
            report = dict(children=[True], counters=[counters])
            self.assertTrue(bench.verify_exchanges(report, side, 1, 10))
            self.assertFalse(bench.verify_exchanges(report, 1-side, 1, 10))
            self.assertFalse(bench.verify_exchanges(report, side, 2, 10))
            for key in counters:
                counters[key] += 1
                self.assertFalse(bench.verify_exchanges(report, side, 1, 10))
                counters[key] -= 1


if __name__ == '__main__':
    unittest.main()
