"""NetSentinel AI - training pipeline.

Trains on KDDTrain+ only. KDDTest+ is touched once, for the final evaluation:
every threshold is chosen on a validation split taken from KDDTrain+.

    python ml/train.py            # writes public/model/*.json and docs/figures/*.png
"""
import json, time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.tree import DecisionTreeClassifier

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
OUT, FIG = ROOT / "public" / "model", ROOT / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True); FIG.mkdir(parents=True, exist_ok=True)

COLS = """duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot
num_failed_logins logged_in num_compromised root_shell su_attempted num_root num_file_creations
num_shells num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count
serror_rate srv_serror_rate rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate
srv_diff_host_rate dst_host_count dst_host_srv_count dst_host_same_srv_rate dst_host_diff_srv_rate
dst_host_same_src_port_rate dst_host_srv_diff_host_rate dst_host_serror_rate
dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate label difficulty""".split()
CAT = ["protocol_type", "service", "flag"]
NUM = [c for c in COLS if c not in CAT + ["label", "difficulty", "num_outbound_cmds"]]  # constant column dropped
LOG = ["duration", "src_bytes", "dst_bytes", "wrong_fragment", "urgent", "hot", "num_failed_logins",
       "num_compromised", "su_attempted", "num_root", "num_file_creations", "num_shells",
       "num_access_files", "count", "srv_count"]
CLASSES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
FAMILY = {"Normal": "normal", "DoS": "back land neptune pod smurf teardrop apache2 udpstorm processtable mailbomb worm",
 "Probe": "satan ipsweep nmap portsweep mscan saint",
 "R2L": "guess_passwd ftp_write imap phf multihop warezmaster warezclient spy xlock xsnoop snmpguess snmpgetattack httptunnel sendmail named",
 "U2R": "buffer_overflow loadmodule rootkit perl sqlattack xterm ps"}
MAP = {a: k for k, v in FAMILY.items() for a in v.split()}

def load(name):
    d = pd.read_csv(ROOT / "ml" / "data" / name, names=COLS)
    d["y"] = d.label.map(MAP).map(CLASSES.index)
    assert d.y.notna().all(), "unmapped attack label"
    return d

def numeric(d):
    X = d[NUM].astype(float).copy()
    X[LOG] = np.log1p(X[LOG])
    return X.to_numpy()

class Encoder:
    def fit(self, d):
        X = numeric(d); self.lo, self.hi = X.min(0), X.max(0)
        self.cats = {c: sorted(d[c].unique()) for c in CAT}; return self
    def transform(self, d):
        X = np.clip((numeric(d) - self.lo) / np.where(self.hi > self.lo, self.hi - self.lo, 1), 0, 1.5)
        return np.hstack([X] + [(d[c].to_numpy()[:, None] == np.array(v)[None]).astype(float) for c, v in self.cats.items()])

def binary(y, flag, score):
    return dict(accuracy=accuracy_score(y, flag), precision=precision_score(y, flag), recall=recall_score(y, flag),
                f1=f1_score(y, flag), auc=roc_auc_score(y, score),
                fpr=float(((flag == 1) & (y == 0)).sum() / (y == 0).sum()))

def recon(ae, X): return ((ae.predict(X) - X) ** 2).mean(1)

BUDGET = 0.03   # every detector may flag at most 3% of validation normals

def pick_threshold(y, s, budget=BUDGET):
    """Alert when score > threshold; at most `budget` of validation normals do."""
    n = np.sort(s[y == 0])[::-1]
    return float(n[int(budget * len(n))])

def main():
    t0 = time.time()
    tr_all, te = load("KDDTrain+.txt"), load("KDDTest+.txt")
    tr, va = train_test_split(tr_all, test_size=0.2, stratify=tr_all.label.where(tr_all.label.map(tr_all.label.value_counts()) > 5, "rare"), random_state=42)
    enc = Encoder().fit(tr)
    Xtr, Xva, Xte = map(enc.transform, (tr, va, te))
    ytr, yva, yte = (d.y.to_numpy().astype(int) for d in (tr, va, te))
    btr, bva, bte = (np.minimum(y, 1) for y in (ytr, yva, yte))
    novel = (~te.label.isin(set(tr_all.label))).to_numpy()
    res, roc = {}, {}

    def evaluate(sva, ste, thr):
        r = dict(validation=binary(bva, (sva > thr).astype(int), sva), test=binary(bte, (ste > thr).astype(int), ste), threshold=float(thr))
        r["test"]["novel_recall"] = float((ste[novel] > thr).mean()); return r

    def report(name, sva, ste, default=True):
        r = evaluate(sva, ste, pick_threshold(bva, sva))
        if default: r["default"] = evaluate(sva, ste, 0.5)     # the usual 50% cut-off, for comparison
        res[name] = r; roc[name] = roc_curve(bte, ste)[:2]; t = r["test"]
        print(f"{name:22s} thr {r['threshold']:.4f} | acc {t['accuracy']:.4f} rec {t['recall']:.4f} f1 {t['f1']:.4f} fpr {t['fpr']:.4f} novel {t['novel_recall']:.3f} | at 50%: " + (f"acc {r['default']['test']['accuracy']:.4f} rec {r['default']['test']['recall']:.4f}" if default else "-") + f"  [{time.time()-t0:.0f}s]", flush=True)

    ae = MLPRegressor(hidden_layer_sizes=(64, 24, 8, 24, 64), alpha=1e-4, batch_size=512, max_iter=30, early_stopping=True, n_iter_no_change=5, random_state=42).fit(Xtr[btr == 0], Xtr[btr == 0])
    E = recon(ae, Xte)
    zoo = {"Logistic Regression": LogisticRegression(max_iter=400), "Decision Tree": DecisionTreeClassifier(random_state=42),
           "Gradient Boosting": HistGradientBoostingClassifier(random_state=42),
           "Deep Neural Network": MLPClassifier((96, 48, 24), alpha=1e-3, batch_size=512, max_iter=25, early_stopping=True, n_iter_no_change=5, random_state=42),
           "Autoencoder": None, "Random Forest": RandomForestClassifier(100, n_jobs=-1, random_state=42)}
    for n, m in zoo.items():
        if m is None: report(n, recon(ae, Xva), E, default=False); continue
        m.fit(Xtr, ytr); report(n, 1 - m.predict_proba(Xva)[:, 0], 1 - m.predict_proba(Xte)[:, 0])
    F, T, AT = m, res["Random Forest"]["threshold"], res["Autoencoder"]["threshold"]
    seeds = []
    for seed in (1, 2, 3):                                     # only to measure variation
        f = RandomForestClassifier(100, n_jobs=-1, random_state=seed).fit(Xtr, ytr)
        a, b = 1 - f.predict_proba(Xva)[:, 0], 1 - f.predict_proba(Xte)[:, 0]
        seeds.append(evaluate(a, b, pick_threshold(bva, a))["test"])
    print("forest seeds", [(round(s["accuracy"], 4), round(s["recall"], 4), round(s["fpr"], 4)) for s in seeds])

    P = F.predict_proba(Xte); pa = 1 - P[:, 0]; flag = pa > T
    verdict = np.where(~flag, 0, np.where(pa >= 0.5, P[:, 1:].argmax(1) + 1, 5))   # 5 = suspicious, family unknown
    per_attack = [dict(label=l, family=CLASSES[int(g.y.iloc[0])], n=len(g), detected=float(flag[g.index].mean()), novel=bool(novel[g.index[0]]))
                  for l, g in te.groupby("label") if l != "normal"]
    sel = ROOT / "ml" / "selection.json"
    metrics = dict(models=res, deployed="Random Forest", seeds=seeds, classes=CLASSES, budget=BUDGET,
        selection={k: {q: v[q] for q in ("mean_over_types", "fpr")} for k, v in json.loads(sel.read_text()).items()} if sel.exists() else {},
        verdict_matrix=[[int(((yte == i) & (verdict == j)).sum()) for j in range(6)] for i in range(5)],
        per_class_recall={c: float(flag[yte == i].mean()) for i, c in enumerate(CLASSES) if i},
        per_attack=sorted(per_attack, key=lambda r: -r["n"]),
        data=dict(train=len(tr), validation=len(va), test=len(te), novel_test=int(novel.sum()), novel_types=int(te.label[novel].nunique()),
                  train_classes={c: int((tr_all.y == i).sum()) for i, c in enumerate(CLASSES)},
                  test_classes={c: int((yte == i).sum()) for i, c in enumerate(CLASSES)}))
    (OUT / "metrics.json").write_text(json.dumps(metrics))

    leaves, trees = {}, []
    for t in F.estimators_:
        t = t.tree_; f, th, l, r = [], [], [], []
        for i in range(t.node_count):
            if t.children_left[i] < 0:
                p = t.value[i][0]; key = tuple(np.round(p / p.sum(), 6)); f.append(-1); th.append(0); l.append(leaves.setdefault(key, len(leaves))); r.append(0)
            else:
                f.append(int(t.feature[i])); l.append(int(t.children_left[i])); r.append(int(t.children_right[i]))
                th.append(float(t.threshold[i]))            # keep full precision: rounding flips decisions
        trees.append([f, th, l, r])
    dense = lambda m: [dict(W=np.round(w.T, 5).tolist(), b=np.round(b, 5).tolist()) for w, b in zip(m.coefs_, m.intercepts_)]
    normal = tr[tr.y == 0]
    model = dict(version="1.0.0", classes=CLASSES, numeric=NUM, log=LOG, lo=enc.lo.tolist(), hi=enc.hi.tolist(), categories=enc.cats,
        forest=dict(leaves=[list(map(float, k)) for k in leaves], trees=trees), threshold=T, autoencoder=dense(ae), ae_threshold=AT,
        baseline={**{c: float(normal[c].median()) for c in NUM}, **{c: normal[c].mode()[0] for c in CAT}})
    (OUT / "model.json").write_text(json.dumps(model, separators=(",", ":")))

    keep = COLS[:-2]
    rng = np.random.default_rng(7)
    idx = rng.permutation(np.concatenate([rng.choice(np.flatnonzero(yte == i), k, replace=False) for i, k in enumerate((330, 130, 80, 80, 20))]))
    (OUT / "stream.json").write_text(json.dumps(dict(columns=keep, note="Random sample of KDDTest+, stratified by class", rows=[te.loc[i, keep].tolist() + [te.label[i], CLASSES[yte[i]]] for i in idx]), separators=(",", ":"), default=lambda o: o.item()))
    pi = rng.choice(len(te), 400, replace=False)
    (ROOT / "tests" / "parity.json").write_text(json.dumps([dict(record={k: (v.item() if hasattr(v, "item") else v) for k, v in te.loc[i, keep].items()}, probs=P[i].tolist(), error=float(E[i])) for i in pi]))
    figures(res, roc, metrics)
    print(f"done in {time.time()-t0:.0f}s"); print(metrics["verdict_matrix"], metrics["per_class_recall"])
    print([(a["label"], a["n"], round(a["detected"], 2)) for a in metrics["per_attack"] if a["detected"] < .8 or a["novel"]])

def figures(res, roc, m):
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 160})
    ink, teal, red, grey = "#16232b", "#0f766e", "#c2410c", "#b6bfc3"; D = m["deployed"]
    names = list(res); f, a = plt.subplots(figsize=(8, 4))
    v = [res[n]["test"]["f1"] * 100 for n in names]
    a.barh(names, v, color=[teal if n == D else grey for n in names], height=.62); a.invert_yaxis(); a.set_xlim(0, 100); a.set_xlabel("F1 score on KDDTest+ at an equal false-alarm budget (%)")
    for i, x in enumerate(v): a.text(x + 1, i, f"{x:.1f}", va="center", color=ink)
    f.tight_layout(); f.savefig(FIG / "model_comparison.png"); plt.close(f)
    f, a = plt.subplots(figsize=(6, 4.6))
    for n, c in (("Autoencoder", grey), ("Deep Neural Network", red), (D, teal)): a.plot(*roc[n], color=c, lw=2, label=f"{n} (AUC {res[n]['test']['auc']:.3f})")
    for r, k, t in ((res[D]["default"]["test"], "o", "Forest at 50%"), (res[D]["test"], "D", "Forest, calibrated")): a.plot(r["fpr"], r["recall"], k, color=ink, ms=8, label=t)
    a.set_xlabel("False positive rate"); a.set_ylabel("True positive rate"); a.legend(frameon=False, loc="lower right"); f.tight_layout(); f.savefig(FIG / "roc.png"); plt.close(f)
    f, a = plt.subplots(figsize=(7, 4)); M = np.array(m["verdict_matrix"]); R = M / M.sum(1, keepdims=True)
    a.imshow(R, cmap="GnBu", vmin=0, vmax=1, aspect="auto"); a.set_xticks(range(6), CLASSES + ["Unknown"]); a.set_yticks(range(5), CLASSES); a.set_xlabel("System verdict"); a.set_ylabel("True class")
    for i in range(5):
        for j in range(6): a.text(j, i, f"{M[i,j]:,}", ha="center", va="center", color="white" if R[i, j] > .55 else ink)
    f.tight_layout(); f.savefig(FIG / "confusion.png"); plt.close(f)

if __name__ == "__main__": main()
