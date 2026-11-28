"""ML training and model compatibility."""
import unittest

import numpy as np

from helpers import Base
from sentinel import features
from sentinel.model import MalwareModel


class Training(Base):
    def data(self, n=600, seed=0):
        rng = np.random.default_rng(seed)
        d = len(features.extract(b"x")[0])
        X = rng.normal(size=(n, d)).astype(np.float32)
        y = (rng.random(n) < 0.5).astype(int)
        X[y == 1, :5] += 2.5
        H = np.array([f"{i:064x}" for i in range(n)])
        T = np.arange(n, dtype=float)
        return X, y, H, T

    def test_dedupe_and_measured_report(self):
        X, y, H, T = self.data()
        H[1] = H[0]; y[1] = 1 - y[0]
        H[3] = H[2]; y[3] = y[2]
        m = MalwareModel.train(X, y, H, T, split="time", log=lambda *a: None)
        r = m.report
        self.assertEqual(r.n_train + r.n_calibration + r.n_test, len(y) - 3)
        self.assertGreater(r.auc, 0.8)

    def test_feature_version_mismatch_disables_model(self):
        X, y, H, T = self.data()
        m = MalwareModel.train(X, y, H, T, log=lambda *a: None)
        m.feature_version = 1
        m.save(self.home / "model")
        s = self.scanner()
        self.assertIsNone(s.model)
        self.assertIn("retrain", s.model_problem)


if __name__ == "__main__":
    unittest.main()
