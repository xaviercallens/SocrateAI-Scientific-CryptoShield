"""Validation tests for D4: dudect interleaving harness, pooled upper-tail cropping, thresholds."""

from __future__ import annotations

import hmac
import math
import os
import random
import statistics
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import mini_cirg as M  # noqa: E402

try:
    import numpy as np

    HAVE_NUMPY = True
except ImportError:  # pragma: no cover
    HAVE_NUMPY = False
STRICT = os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1"


def needs_numpy(fn):
    def wrapper(self, *a, **k):
        if not HAVE_NUMPY:
            if STRICT:
                self.fail("CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 but numpy is unavailable")
            self.skipTest("numpy not installed (optional extra)")
        return fn(self, *a, **k)

    wrapper.__name__ = fn.__name__
    return wrapper


class _DriftingClock:
    """Virtual clock: each timed call costs 1000 ns + small noise + a step drift after N calls."""

    def __init__(self, step_after: int, seed: int = 1) -> None:
        self.now = 0
        self.calls = 0
        self.step_after = step_after
        self.rng = random.Random(seed)

    def timer(self) -> int:
        return self.now

    def fn(self, _x) -> None:
        self.calls += 1
        drift = 40 if self.calls > self.step_after else 0
        self.now += 1000 + drift + int(self.rng.gauss(0, 5))


class TestInterleavingHarness(unittest.TestCase):
    def test_random_interleaving_and_inputs_prepared_before_timing(self) -> None:
        events = []
        clock = {"t": 0}

        def timer():
            clock["t"] += 1
            return clock["t"]

        def fn(x):
            events.append(("run", x))

        def mk_a():
            events.append(("make", "a"))
            return "a"

        def mk_b():
            events.append(("make", "b"))
            return "b"

        a, b = M.measure_interleaved(fn, mk_a, mk_b, 400, seed=3, warmup=0, timer=timer)
        self.assertEqual(len(a) + len(b), 400)
        self.assertTrue(150 < len(a) < 250)
        first_run = next(i for i, e in enumerate(events) if e[0] == "run")
        self.assertTrue(all(e[0] == "make" for e in events[:first_run]))
        self.assertTrue(all(e[0] == "run" for e in events[first_run:]))
        order = [e[1] for e in events if e[0] == "run"]
        switches = sum(1 for p, q in zip(order, order[1:]) if p != q)
        self.assertGreater(switches, 100)  # interleaved, not two blocks

    def test_rejects_too_few_measurements(self) -> None:
        with self.assertRaises(ValueError):
            M.measure_interleaved(lambda x: None, lambda: 0, lambda: 1, 5)

    @needs_numpy
    def test_block_collection_false_positive_removed_by_interleaving(self) -> None:
        # Identical work for both classes; only time drifts.  Block collection flags it.
        n = 4000
        blk = _DriftingClock(step_after=n)
        block_a, block_b = [], []
        for i in range(2 * n):
            t0 = blk.timer()
            blk.fn(None)
            (block_a if i < n else block_b).append(float(blk.timer() - t0))
        self.assertTrue(M.detect_timing_leakage_welch(block_a, block_b, threshold=10.0)["leak_detected"])

        inter = _DriftingClock(step_after=n)
        a, b = M.measure_interleaved(inter.fn, lambda: 0, lambda: 1, 2 * n, seed=7, warmup=0, timer=inter.timer)
        self.assertFalse(M.detect_timing_leakage_welch(a, b, threshold=10.0)["leak_detected"])

    @needs_numpy
    def test_real_leaky_compare_flagged_at_strict_threshold(self) -> None:
        secret = os.urandom(64)

        def leaky(x):
            for p, q in zip(secret, x):
                if p != q:
                    return False
            return True

        res = M.dudect_measure_and_test(leaky, lambda: bytes(secret), lambda: os.urandom(64), 20000)
        self.assertEqual(res["threshold"], M.DUDECT_STRICT_T_THRESHOLD)
        self.assertTrue(res["leak_detected"], res)

    @needs_numpy
    def test_real_compare_digest_not_flagged_at_strict_threshold(self) -> None:
        secret = os.urandom(64)
        ts = []
        for _ in range(3):
            r = M.dudect_measure_and_test(
                lambda x: hmac.compare_digest(secret, x), lambda: bytes(secret), lambda: os.urandom(64), 20000
            )
            ts.append(max(abs(r["order1_t_statistic"]), abs(r["cropped_t_statistic"])))
        self.assertLess(statistics.median(ts), M.DUDECT_STRICT_T_THRESHOLD, ts)


class TestPooledCropping(unittest.TestCase):
    def test_percentiles_follow_dudect_formula(self) -> None:
        self.assertEqual(len(M.DUDECT_CROP_PERCENTILES), 10)
        self.assertAlmostEqual(M.DUDECT_CROP_PERCENTILES[0], 0.5)
        self.assertAlmostEqual(M.DUDECT_CROP_PERCENTILES[-1], 1 - 2**-10)
        self.assertEqual(M.DUDECT_DEFAULT_T_THRESHOLD, 4.5)
        self.assertEqual(M.DUDECT_STRICT_T_THRESHOLD, 10.0)

    @needs_numpy
    def test_rare_slow_path_under_heavy_tail_noise(self) -> None:
        rng = np.random.default_rng(1)

        def gen(n, slow):
            x = rng.normal(1000, 5, n)
            spikes = rng.random(n) < 0.01
            x[spikes] += rng.exponential(1e5, spikes.sum())
            if slow:
                x[rng.random(n) < 0.03] += 200
            return x

        a, b = gen(20000, False), gen(20000, True)
        res = M.detect_timing_leakage_welch(a.tolist(), b.tolist(), threshold=10.0)
        self.assertLess(abs(res["order1_t_statistic"]), 10.0)  # raw test drowned by spikes
        self.assertTrue(res["cropped_leak_detected"], res)
        self.assertEqual(res["cropping"], "dudect-style upper-tail crop at pooled percentiles")
        # The previous per-class two-sided 5% trimming hides it.
        ta, tb = np.sort(a)[1000:-1000], np.sort(b)[1000:-1000]
        t_old = (ta.mean() - tb.mean()) / math.sqrt(ta.var(ddof=1) / ta.size + tb.var(ddof=1) / tb.size)
        self.assertLess(abs(t_old), 10.0)

        null = M.detect_timing_leakage_welch(gen(20000, False).tolist(), gen(20000, False).tolist(), threshold=10.0)
        self.assertFalse(null["leak_detected"])

    @needs_numpy
    def test_gaussian_null_false_positive_rate_at_default_threshold(self) -> None:
        rng = np.random.default_rng(2)
        fps = sum(
            M.detect_timing_leakage_welch(rng.normal(1000, 5, 2000).tolist(), rng.normal(1000, 5, 2000).tolist())["leak_detected"]
            for _ in range(100)
        )
        self.assertLessEqual(fps, 2)


if __name__ == "__main__":
    unittest.main()
