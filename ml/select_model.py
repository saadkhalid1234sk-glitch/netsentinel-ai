"""Choose the deployed detector without the test set.

Hides whole attack types from training (5 folds), then measures how many connections
of the hidden types each detector finds at a 3% validation false-alarm budget.
"""
import json, warnings
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier, MLPRegressor
from train import OUT, Encoder, load, recon
warnings.filterwarnings("ignore")
BUDGET = 0.03
d = load("KDDTrain+.txt"); types = sorted(set(d.label) - {"normal"})
folds = [list(f) for f in np.array_split(np.random.default_rng(0).permutation(types), 5)]
found = {}
def rank(ref, s): return np.searchsorted(np.sort(ref), s, side="left") / len(ref)   # share of validation normals scoring lower
for k, hidden in enumerate(folds):
    known = d[~d.label.isin(hidden)]; tr, va = train_test_split(known, test_size=0.2, random_state=42, stratify=known.y.where(known.y < 4, 3))
    H = d[d.label.isin(hidden)]; enc = Encoder().fit(tr); Xt, Xh = enc.transform(tr), enc.transform(H); Xn = enc.transform(va[va.y == 0]); y = tr.y.astype(int)
    # half of the validation normals set the threshold, the other half measure the real false-alarm rate
    P = lambda m: (lambda X: 1 - m.predict_proba(X)[:, 0])
    ae = MLPRegressor(hidden_layer_sizes=(64, 24, 8, 24, 64), alpha=1e-4, batch_size=512, max_iter=30, early_stopping=True, n_iter_no_change=5, random_state=42).fit(Xt[y == 0], Xt[y == 0])
    S = {"Random Forest": P(RandomForestClassifier(150, n_jobs=-1, random_state=42).fit(Xt, y)), "Gradient Boosting": P(HistGradientBoostingClassifier(random_state=42).fit(Xt, y)),
         "Neural network": P(MLPClassifier((96, 48, 24), alpha=1e-3, batch_size=512, max_iter=25, early_stopping=True, n_iter_no_change=5, random_state=42).fit(Xt, y)), "Autoencoder": lambda X: recon(ae, X)}
    sc = {n: (f(Xn), f(Xh)) for n, f in S.items()}
    for c in ("Random Forest", "Gradient Boosting", "Neural network"):
        sc[c + " + autoencoder"] = tuple(np.maximum(rank(sc[c][0], sc[c][i]), rank(sc["Autoencoder"][0], sc["Autoencoder"][i])) for i in (0, 1))
    for n, (a, b) in sc.items():
        c, m = a[::2], a[1::2]; thr = np.sort(c)[::-1][int(BUDGET * len(c))]
        for t in hidden: found.setdefault(n, {})[t] = float((b[(H.label == t).to_numpy()] > thr).mean())
        found[n].setdefault("_fpr", []).append(float((m > thr).mean()))
    print("fold", k, hidden, flush=True)
n = d.label.value_counts(); res = {}
for m, r in found.items():
    v = {t: r[t] for t in types}; big = [t for t in types if n[t] >= 20]
    res[m] = dict(mean_over_types=float(np.mean(list(v.values()))), mean_over_common_types=float(np.mean([v[t] for t in big])), fpr=float(np.mean(r["_fpr"])), per_type=v)
    print(f"{m:34s} types {res[m]['mean_over_types']:.3f} common {res[m]['mean_over_common_types']:.3f} fpr {res[m]['fpr']:.4f}")
(OUT.parent.parent / "ml" / "selection.json").write_text(json.dumps(res, indent=1))
