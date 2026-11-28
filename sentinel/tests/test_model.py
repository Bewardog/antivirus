"""ML training methodology (#10). Synthetic numeric data only."""
import unittest

import numpy as np

from helpers import Base
from sentinel import features
from sentinel.model import MalwareModel, DatasetError, threshold_at_fpr, wilson, split_data

D = len(features.extract(b"x")[0])
quiet = dict(log=lambda *a: None)


def data(n=800, seed=0, times=None):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, D)).astype(np.float32)
    y = (rng.random(n) < 0.5).astype(int)
    X[y == 1, :5] += 2.5
    H = np.array([f"{i:064x}" for i in range(n)])
    T = np.arange(1, n + 1, dtype=float) * 86400 + 1.6e9 if times is None else times
    return X, y, H, T


class Thresholds(unittest.TestCase):
    def test_fpr_never_exceeded_on_calibration_even_with_ties(self):
        for scores in (np.r_[np.zeros(990), np.full(10, 0.7)], np.full(1000, 0.3), np.linspace(0, 1, 1000)):
            for fpr in (0.01, 0.001):
                t = threshold_at_fpr(scores, fpr)
                self.assertLessEqual((scores >= t).mean(), fpr + 1e-12)

    def test_empty_benign_refused(self):
        with self.assertRaises(DatasetError):
            threshold_at_fpr(np.array([]), 0.01)

    def test_wilson_interval(self):
        lo, hi = wilson(0, 1000)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.0)          # zero observed false positives is NOT a 0% rate
        self.assertEqual(wilson(0, 0), (0.0, 1.0))


class Splits(unittest.TestCase):
    def test_time_split_refuses_when_benign_is_all_older(self):
        X, y, H, _ = data()
        T = np.where(y == 0, 1.5e9, 1.7e9) + np.arange(len(y))   # every benign file older than every malware
        with self.assertRaises(DatasetError) as cm:
            split_data(X, y, T, "time", 0)
        self.assertIn("Benign dates span", str(cm.exception))

    def test_time_split_requires_every_date(self):
        X, y, H, T = data()
        T = T.copy(); T[5] = 0
        with self.assertRaises(DatasetError):
            split_data(X, y, T, "time", 0)

    def test_time_split_uses_one_common_cutoff(self):
        X, y, H, T = data()
        tr, cal, te, info = split_data(X, y, T, "time", 0)
        self.assertLess(T[tr].max(), T[cal].min())
        self.assertLess(T[cal].max(), T[te].min())

    def test_families_stay_in_one_split(self):
        X, y, H, T = data()
        fams = np.array([f"fam{i % 40}" if lab == 1 else "" for i, lab in enumerate(y)], dtype=object)
        tr, cal, te, _ = split_data(X, y, T, "random", 0, fams)
        mal = lambda ix: {fams[i] for i in ix if y[i] == 1}  # noqa: E731
        self.assertFalse(mal(tr) & mal(te))
        self.assertFalse(mal(cal) & mal(te))

    def test_few_huge_families_are_refused_clearly(self):
        X, y, H, T = data()
        fams = np.array(["onlyfam" if lab == 1 else "" for lab in y], dtype=object)   # 1 family: one split gets all
        with self.assertRaises(DatasetError) as cm:
            split_data(X, y, T, "random", 0, fams)
        self.assertIn("malicious", str(cm.exception))


class Training(Base):
    def test_report_has_measured_rates_cis_balance_and_leakage(self):
        X, y, H, T = data()
        H[1] = H[0]; y[1] = 1 - y[0]          # conflicting duplicate -> both dropped
        H[3] = H[2]; y[3] = y[2]              # plain duplicate -> one dropped
        m = MalwareModel.train(X, y, H, T, split="time", provenance=["unit test"], **quiet)
        r = m.report
        self.assertEqual(r.n_train + r.n_calibration + r.n_test, len(y) - 3)
        self.assertGreater(r.auc, 0.8)
        self.assertEqual(set(r.class_balance), {"train", "calibration", "test"})
        lo, hi = r.fpr_block_ci
        self.assertLessEqual(lo, r.fpr_block); self.assertGreaterEqual(hi, r.fpr_block)
        self.assertIn("test_samples_with_near_identical_train_vector", r.leakage)
        self.assertTrue(any("too few benign" in w for w in r.warnings))   # 800 samples can't show 0.1%
        self.assertEqual(r.provenance, ["unit test"])

    def test_near_duplicate_leakage_is_detected(self):
        X, y, H, T = data()
        X[-1] = X[0]; y[-1] = y[0]             # same vector, different hash, train vs test
        r = MalwareModel.train(X, y, H, T, split="time", **quiet).report
        self.assertGreaterEqual(r.leakage["test_samples_with_near_identical_train_vector"], 1)

    def test_save_load_roundtrip_and_version_mismatch(self):
        X, y, H, T = data()
        m = MalwareModel.train(X, y, H, T, **quiet)
        m.save(self.home / "model")
        self.assertIsNotNone(self.scanner().model)
        m.feature_version = 1
        m.save(self.home / "model")
        s = self.scanner()
        self.assertIsNone(s.model)
        self.assertIn("retrain", s.model_problem)


if __name__ == "__main__":
    unittest.main()
