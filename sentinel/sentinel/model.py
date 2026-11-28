"""ML layer: LightGBM classifier with thresholds set by false-positive rate.

v0.3 training protocol (fixes the leakage ChatGPT's review found):
  * duplicates removed by SHA-256 (a hash labelled both ways is dropped)
  * THREE disjoint sets:
      train        fits the trees
      calibration  early stopping + threshold selection
      test         touched once, at the end, for the numbers we report
  * split='time' (recommended): if the data has first-seen timestamps, the newest
    samples go to calibration/test, so results show performance on NEW malware.
  * the reported FPR/TPR come from the test set, i.e. measured, not targets.
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, asdict

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from .features import FEATURE_VERSION


@dataclass
class Thresholds:
    warn: float
    block: float
    target_fpr_warn: float
    target_fpr_block: float


@dataclass
class TestReport:
    split: str
    n_train: int
    n_calibration: int
    n_test: int
    n_test_benign: int
    n_test_malicious: int
    auc: float
    fpr_warn: float
    tpr_warn: float
    fpr_block: float
    tpr_block: float
    block_fpr_resolution: float   # smallest FPR measurable with this many benign test files


def threshold_at_fpr(benign_scores: np.ndarray, fpr: float) -> float:
    """Smallest threshold such that at most `fpr` of benign scores are >= it."""
    s = np.sort(benign_scores)
    k = min(max(int(np.ceil(len(s) * (1 - fpr))), 0), len(s) - 1)
    return float(np.nextafter(s[k], 1.0))


def dedupe(X, y, hashes, times=None):
    """Drop duplicate hashes; drop hashes that appear with both labels."""
    if hashes is None:
        return X, y, times, 0
    labels: dict[str, set] = {}
    for h, lab in zip(hashes, y):
        labels.setdefault(h, set()).add(int(lab))
    seen, keep = set(), []
    for i, h in enumerate(hashes):
        if h in seen or len(labels[h]) > 1:
            continue
        seen.add(h); keep.append(i)
    keep = np.array(keep, dtype=int)
    removed = len(y) - len(keep)
    return X[keep], y[keep], (times[keep] if times is not None else None), removed


def split_data(X, y, times, split: str, seed: int):
    """Return (train, calibration, test) index arrays: 70/15/15."""
    idx = np.arange(len(y))
    if split == "time":
        if times is None or np.all(times == 0):
            raise ValueError("split='time' needs first-seen timestamps (sentinel extract --times CSV)")
        order = idx[np.argsort(times, kind="stable")]
        a, b = int(len(order) * 0.70), int(len(order) * 0.85)
        return order[:a], order[a:b], order[b:]
    tr, rest = train_test_split(idx, test_size=0.30, stratify=y, random_state=seed)
    cal, te = train_test_split(rest, test_size=0.50, stratify=y[rest], random_state=seed)
    return tr, cal, te


class MalwareModel:
    def __init__(self, booster=None, thresholds=None, report=None, feature_version=FEATURE_VERSION):
        self.booster = booster
        self.thresholds: Thresholds = thresholds
        self.report: TestReport = report
        self.feature_version = feature_version

    @classmethod
    def train(cls, X, y, hashes=None, times=None, split="random", target_fpr_warn=0.01,
              target_fpr_block=0.001, seed=0, rounds=1000, log=print) -> "MalwareModel":
        X, y, times, removed = dedupe(X, y, hashes, times)
        if removed:
            log(f"removed {removed} duplicate/conflicting samples")
        tr, cal, te = split_data(X, y, times, split, seed)
        for name, ix in (("calibration", cal), ("test", te)):
            if len(set(y[ix])) < 2:
                raise ValueError(f"{name} set has only one class; add more data of both kinds")
        params = dict(objective="binary", learning_rate=0.05, num_leaves=64,
                      feature_fraction=0.5, bagging_fraction=0.8, bagging_freq=1,
                      min_data_in_leaf=20, verbose=-1, seed=seed,
                      scale_pos_weight=0.5)  # a false positive costs more than a miss
        dtr = lgb.Dataset(X[tr], y[tr])
        dcal = lgb.Dataset(X[cal], y[cal], reference=dtr)
        booster = lgb.train(params, dtr, num_boost_round=rounds, valid_sets=[dcal],
                            callbacks=[lgb.early_stopping(50, verbose=False)])

        pc = booster.predict(X[cal])
        th = Thresholds(threshold_at_fpr(pc[y[cal] == 0], target_fpr_warn),
                        threshold_at_fpr(pc[y[cal] == 0], target_fpr_block),
                        target_fpr_warn, target_fpr_block)

        pt = booster.predict(X[te]); yt = y[te]
        ben, mal = pt[yt == 0], pt[yt == 1]
        rep = TestReport(
            split=split, n_train=len(tr), n_calibration=len(cal), n_test=len(te),
            n_test_benign=len(ben), n_test_malicious=len(mal),
            auc=float(roc_auc_score(yt, pt)),
            fpr_warn=float((ben >= th.warn).mean()), tpr_warn=float((mal >= th.warn).mean()),
            fpr_block=float((ben >= th.block).mean()), tpr_block=float((mal >= th.block).mean()),
            block_fpr_resolution=1.0 / max(len(ben), 1),
        )
        if (y[cal] == 0).sum() < 1 / target_fpr_block or rep.block_fpr_resolution > target_fpr_block:
            log(f"[warn] too few benign samples to measure FPR={target_fpr_block:.2%} "
                f"(the smallest FPR this test set can show is {rep.block_fpr_resolution:.2%}). "
                f"Collect more benign files.")
        return cls(booster, th, rep)

    def score(self, x: np.ndarray) -> float:
        return float(self.booster.predict(x.reshape(1, -1))[0])

    def save(self, d: pathlib.Path):
        d.mkdir(parents=True, exist_ok=True)
        self.booster.save_model(str(d / "model.txt"))
        (d / "model.json").write_text(json.dumps({
            "feature_version": self.feature_version,
            "thresholds": asdict(self.thresholds),
            "test_report": asdict(self.report)}, indent=2))

    @classmethod
    def load(cls, d: pathlib.Path) -> "MalwareModel | None":
        if not (d / "model.txt").exists() or not (d / "model.json").exists():
            return None
        meta = json.loads((d / "model.json").read_text())
        return cls(lgb.Booster(model_file=str(d / "model.txt")), Thresholds(**meta["thresholds"]),
                   TestReport(**meta["test_report"]), meta.get("feature_version", 0))
