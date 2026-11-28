"""ML layer: LightGBM classifier with thresholds set by false-positive rate (0.5, issue #10).

Training protocol
  * exact duplicates removed by SHA-256; a hash labelled both ways is dropped
  * four disjoint roles:
      train        fits the trees
      es           a slice of train used ONLY for early stopping
      calibration  used ONLY to choose thresholds
      test         touched once, at the end, for the numbers reported
  * split="time" (recommended): ONE common cutoff in time for both classes: everything
    before T1 trains, T1..T2 calibrates, after T2 tests. Every sample needs a real
    first-seen date, and each split must contain enough of BOTH classes, otherwise
    training refuses with an explanation (e.g. all benign files are older than all
    malware, which would make the test set almost all malware).
  * split="random": stratified; if malware family labels are given, each family stays
    inside one split so the test isn't full of near-copies of training samples.
  * leakage checks are reported, not hidden: test samples whose feature vector is
    (nearly) identical to a training sample, and families present in both.
  * reported rates come from the untouched test set, with 95% Wilson intervals and the
    smallest false-positive rate the test set can even measure.
"""
from __future__ import annotations

import json
import math
import pathlib
from dataclasses import dataclass, asdict, field

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from .features import FEATURE_VERSION


class DatasetError(ValueError):
    """The data can't support a meaningful evaluation; the message says why."""


@dataclass
class Thresholds:
    warn: float
    block: float
    target_fpr_warn: float
    target_fpr_block: float
    calibration_fpr_warn: float = 0.0     # what the threshold actually gives on calibration data
    calibration_fpr_block: float = 0.0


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
    block_fpr_resolution: float           # smallest FPR measurable with this many benign test files
    fpr_block_ci: tuple = (0.0, 0.0)
    tpr_block_ci: tuple = (0.0, 0.0)
    fpr_warn_ci: tuple = (0.0, 0.0)
    tpr_warn_ci: tuple = (0.0, 0.0)
    class_balance: dict = field(default_factory=dict)   # split -> {"benign": n, "malicious": n}
    leakage: dict = field(default_factory=dict)
    cutoffs: dict = field(default_factory=dict)
    provenance: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def threshold_at_fpr(benign_scores: np.ndarray, fpr: float) -> float:
    """Smallest threshold such that at most `fpr` of benign scores are >= it.
    Ties are safe: everything equal to the k-th score stays BELOW the threshold."""
    s = np.sort(np.asarray(benign_scores, dtype=float))
    if len(s) == 0:
        raise DatasetError("no benign samples to set a threshold on")
    k = min(max(int(np.ceil(len(s) * (1 - fpr))) - 1, 0), len(s) - 1)
    return float(np.nextafter(s[k], np.inf))


def dedupe(X, y, hashes, times=None, families=None):
    """Drop duplicate hashes; drop hashes that appear with both labels."""
    if hashes is None:
        return X, y, times, families, 0
    labels: dict[str, set] = {}
    for h, lab in zip(hashes, y):
        labels.setdefault(h, set()).add(int(lab))
    seen, keep = set(), []
    for i, h in enumerate(hashes):
        if h in seen or len(labels[h]) > 1:
            continue
        seen.add(h); keep.append(i)
    keep = np.array(keep, dtype=int)
    sub = lambda a: a[keep] if a is not None else None  # noqa: E731
    return X[keep], y[keep], sub(times), sub(families), len(y) - len(keep)


def _balance(y, ix) -> dict:
    return {"benign": int((y[ix] == 0).sum()), "malicious": int((y[ix] == 1).sum())}


def split_data(X, y, times, split: str, seed: int, families=None, min_per_class: int = 20):
    """Return (train, calibration, test, info). 70/15/15."""
    idx = np.arange(len(y))
    info = {}
    if split == "time":
        if times is None:
            raise DatasetError("split='time' needs first-seen dates (sentinel extract --times CSV)")
        t = np.asarray(times, dtype=float)
        missing = int((t <= 0).sum())
        if missing:
            raise DatasetError(f"{missing} sample(s) have no first-seen date; a time split needs a date for every "
                               "sample (or use --split random)")
        t1, t2 = np.quantile(t, 0.70), np.quantile(t, 0.85)
        tr, cal, te = idx[t < t1], idx[(t >= t1) & (t < t2)], idx[t >= t2]
        info = {"train_before": float(t1), "test_from": float(t2)}
        for name, ix in (("train", tr), ("calibration", cal), ("test", te)):
            b = _balance(y, ix)
            if min(b.values()) < min_per_class:
                ben, mal = t[y == 0], t[y == 1]
                raise DatasetError(
                    f"the {name} period has {b['benign']} benign and {b['malicious']} malicious samples "
                    f"(need at least {min_per_class} of each). Benign dates span "
                    f"{_d(ben.min())}..{_d(ben.max())}, malware {_d(mal.min())}..{_d(mal.max())}. "
                    "Collect benign files dated across the same period as the malware, or use --split random.")
        return tr, cal, te, info
    if families is not None:
        groups = np.array([f if (lab == 1 and f) else f"benign:{i}" for i, (f, lab) in
                           enumerate(zip(families, y))], dtype=object)
        ug = np.unique(groups)
        rng = np.random.default_rng(seed)
        rng.shuffle(ug)
        a, b = int(len(ug) * 0.70), int(len(ug) * 0.85)
        sets = [set(ug[:a]), set(ug[a:b]), set(ug[b:])]
        tr, cal, te = (idx[np.isin(groups, list(s))] for s in sets)
    else:
        tr, rest = train_test_split(idx, test_size=0.30, stratify=y, random_state=seed)
        cal, te = train_test_split(rest, test_size=0.50, stratify=y[rest], random_state=seed)
    # every partition (train included) needs both classes in usable numbers; a family split with a
    # few huge families can otherwise leave one side empty (0.5.1, #10). Refuse with a clear reason.
    for name, ix in (("train", tr), ("calibration", cal), ("test", te)):
        counts = {0: int((y[ix] == 0).sum()), 1: int((y[ix] == 1).sum())}
        if min(counts.values()) == 0:
            raise DatasetError(f"{name} set has only one class ({counts[0]} benign, {counts[1]} malicious); "
                               "add more data of both kinds" + (" or more distinct families" if families is not None else ""))
        if families is not None and min(counts.values()) < min_per_class:
            raise DatasetError(f"{name} set has too few samples of one class ({counts[0]} benign, {counts[1]} "
                               f"malicious; need at least {min_per_class} each). A few large families can cause "
                               "this; add more families or lower --min-per-class knowingly")
    return tr, cal, te, info


def _d(ts: float) -> str:
    import datetime as dt
    try:
        return dt.datetime.fromtimestamp(ts).date().isoformat()
    except (OverflowError, OSError, ValueError):
        return str(ts)


def leakage_report(X, families, tr, te) -> dict:
    """Test samples with an (almost) identical training vector, and families in both sets."""
    key = lambda row: hash(np.round(row, 3).tobytes())  # noqa: E731
    train_keys = {key(X[i]) for i in tr}
    near = sum(1 for i in te if key(X[i]) in train_keys)
    out = {"test_samples_with_near_identical_train_vector": int(near)}
    if families is not None:
        fam_tr = {families[i] for i in tr if families[i]}
        fam_te = {families[i] for i in te if families[i]}
        shared = sorted(fam_tr & fam_te)
        out["families_in_both_train_and_test"] = len(shared)
        out["shared_family_examples"] = shared[:10]
    return out


class MalwareModel:
    def __init__(self, booster=None, thresholds=None, report=None, feature_version=FEATURE_VERSION):
        self.booster = booster
        self.thresholds: Thresholds = thresholds
        self.report: TestReport = report
        self.feature_version = feature_version

    @classmethod
    def train(cls, X, y, hashes=None, times=None, split="random", target_fpr_warn=0.01,
              target_fpr_block=0.001, seed=0, rounds=1000, families=None, min_per_class=20,
              provenance=None, log=print) -> "MalwareModel":
        X, y = np.asarray(X), np.asarray(y)
        fam = np.asarray(families, dtype=object) if families is not None else None
        X, y, times, fam, removed = dedupe(X, y, hashes, times, fam)
        warnings = []
        if removed:
            log(f"removed {removed} duplicate/conflicting samples")
        tr, cal, te, cut = split_data(X, y, times, split, seed, fam, min_per_class)
        # early stopping on a slice of TRAIN, so calibration is used only for thresholds
        tr_fit, es = train_test_split(tr, test_size=0.15, stratify=y[tr], random_state=seed)
        params = dict(objective="binary", learning_rate=0.05, num_leaves=64,
                      feature_fraction=0.5, bagging_fraction=0.8, bagging_freq=1,
                      min_data_in_leaf=20, verbose=-1, seed=seed,
                      scale_pos_weight=0.5)  # a false positive costs more than a miss
        dtr = lgb.Dataset(X[tr_fit], y[tr_fit])
        des = lgb.Dataset(X[es], y[es], reference=dtr)
        booster = lgb.train(params, dtr, num_boost_round=rounds, valid_sets=[des],
                            callbacks=[lgb.early_stopping(50, verbose=False)])

        pc = booster.predict(X[cal]); bc = pc[y[cal] == 0]
        tw, tb = threshold_at_fpr(bc, target_fpr_warn), threshold_at_fpr(bc, target_fpr_block)
        th = Thresholds(tw, tb, target_fpr_warn, target_fpr_block,
                        float((bc >= tw).mean()), float((bc >= tb).mean()))

        pt = booster.predict(X[te]); yt = y[te]
        ben, mal = pt[yt == 0], pt[yt == 1]
        k = lambda arr, t: int((arr >= t).sum())  # noqa: E731
        rep = TestReport(
            split=split, n_train=len(tr), n_calibration=len(cal), n_test=len(te),
            n_test_benign=len(ben), n_test_malicious=len(mal),
            auc=float(roc_auc_score(yt, pt)),
            fpr_warn=float((ben >= tw).mean()), tpr_warn=float((mal >= tw).mean()),
            fpr_block=float((ben >= tb).mean()), tpr_block=float((mal >= tb).mean()),
            block_fpr_resolution=1.0 / max(len(ben), 1),
            fpr_block_ci=wilson(k(ben, tb), len(ben)), tpr_block_ci=wilson(k(mal, tb), len(mal)),
            fpr_warn_ci=wilson(k(ben, tw), len(ben)), tpr_warn_ci=wilson(k(mal, tw), len(mal)),
            class_balance={"train": _balance(y, tr), "calibration": _balance(y, cal), "test": _balance(y, te)},
            leakage=leakage_report(X, fam, tr, te), cutoffs=cut, provenance=list(provenance or []))
        if rep.block_fpr_resolution > target_fpr_block or (y[cal] == 0).sum() < 1 / target_fpr_block:
            warnings.append(f"too few benign samples to measure FPR={target_fpr_block:.2%}: the test set can only "
                            f"resolve {rep.block_fpr_resolution:.2%}. Treat the block threshold as unvalidated.")
        if rep.leakage.get("test_samples_with_near_identical_train_vector"):
            warnings.append(f"{rep.leakage['test_samples_with_near_identical_train_vector']} test sample(s) have a "
                            "near-identical training sample; results may be optimistic.")
        if rep.leakage.get("families_in_both_train_and_test"):
            warnings.append(f"{rep.leakage['families_in_both_train_and_test']} malware families appear in both "
                            "train and test; results may be optimistic for NEW families.")
        rep.warnings = warnings
        for w in warnings:
            log(f"[warn] {w}")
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
        rep = meta["test_report"]
        rep = TestReport(**{k: v for k, v in rep.items() if k in TestReport.__dataclass_fields__})
        th = meta["thresholds"]
        th = Thresholds(**{k: v for k, v in th.items() if k in Thresholds.__dataclass_fields__})
        return cls(lgb.Booster(model_file=str(d / "model.txt")), th, rep, meta.get("feature_version", 0))
