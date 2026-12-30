"""Generate SYNTHETIC flow data (or load --csv), analyse it, train and save the models."""
import argparse, joblib, numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, ConfusionMatrixDisplay

F = ["duration","packets","bytes","pkts_per_s","mean_size","syn_ratio","dst_ports"]

def synth(seed=42):
    r = np.random.default_rng(seed)
    # label: rows, then median duration, packets, mean size, SYN ratio, ports contacted
    spec = {"Normal":(7000,5,30,500,.08,3), "DoS":(1200,2,400,120,.55,2),
            "PortScan":(1000,.3,3,70,.75,60), "BruteForce":(800,8,45,180,.15,2)}
    out = []
    for label,(n,d,p,s,syn,ports) in spec.items():
        j = lambda m,sd: m*r.lognormal(0,sd,n)
        x = pd.DataFrame({"duration":j(d,.9), "packets":np.ceil(j(p,.9)),
            "mean_size":j(s,.5).clip(40,1500), "syn_ratio":(syn+r.normal(0,.12,n)).clip(0,1),
            "dst_ports":np.ceil(j(ports,.8))})
        x["bytes"] = x.packets*x.mean_size
        x["pkts_per_s"] = x.packets/x.duration
        x["label"] = label
        out.append(x)
    return pd.concat(out)[F+["label"]].sample(frac=1, random_state=seed)

ap = argparse.ArgumentParser(); ap.add_argument("--csv"); a = ap.parse_args()
df = pd.read_csv(a.csv) if a.csv else synth()
df = df.replace([np.inf,-np.inf], np.nan).dropna().drop_duplicates()
df.to_csv("dataset.csv", index=False)
print(df.label.value_counts(), df[F].describe().T.round(2), sep="\n")

df.label.value_counts().plot.bar(title="Class distribution"); plt.tight_layout(); plt.savefig("class_distribution.png"); plt.close()
Xtr,Xte,ytr,yte = train_test_split(df[F], df.label, test_size=.25, stratify=df.label, random_state=1)
rf = RandomForestClassifier(n_estimators=100, max_depth=14, class_weight="balanced", random_state=1).fit(Xtr,ytr)
iso = IsolationForest(contamination=.02, random_state=1).fit(Xtr[ytr=="Normal"])
pred = rf.predict(Xte)
rep = classification_report(yte, pred, digits=3); print(rep)
flag = iso.predict(Xte)==-1
an = f"Isolation Forest: detects {flag[yte!='Normal'].mean():.1%} of attacks, false positive rate {flag[yte=='Normal'].mean():.1%}"
print(an); open("metrics.txt","w").write(rep+"\n"+an+"\n")
ConfusionMatrixDisplay.from_predictions(yte, pred, cmap="Blues"); plt.tight_layout(); plt.savefig("confusion_matrix.png"); plt.close()
pd.Series(rf.feature_importances_, F).sort_values().plot.barh(title="Feature importance"); plt.tight_layout(); plt.savefig("feature_importance.png"); plt.close()
joblib.dump({"rf":rf,"iso":iso,"features":F}, "model.joblib")
