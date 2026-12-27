"""Train Random Forest and Logistic Regression, compare them, save the better one (by recall, then F1)."""
import argparse, json, time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from features import extract, FEATURE_NAMES

ap = argparse.ArgumentParser()
ap.add_argument('--csv', default='data/synthetic_urls.csv', help='columns: url,label (1=phishing)')
a = ap.parse_args()

df = pd.read_csv(a.csv).dropna()
X, y, kept = [], [], 0
for u, l in zip(df['url'], df['label']):
    e = extract(str(u))
    if e:
        X.append([e[0][k] for k in FEATURE_NAMES]); y.append(int(l)); kept += 1
X, y = np.array(X, float), np.array(y)
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=7)

models = {
    'Random Forest': RandomForestClassifier(n_estimators=200, random_state=7, class_weight='balanced'),
    'Logistic Regression': make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight='balanced')),
}
report, best, best_key = {}, None, (-1, -1)
for name, m in models.items():
    m.fit(Xtr, ytr)
    t0 = time.perf_counter(); pred = m.predict(Xte); ms = (time.perf_counter() - t0) / len(Xte) * 1000
    tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
    r = dict(accuracy=accuracy_score(yte, pred), precision=precision_score(yte, pred),
             recall=recall_score(yte, pred), f1=f1_score(yte, pred), ms_per_url=ms,
             tp=int(tp), fn=int(fn), fp=int(fp), tn=int(tn))
    report[name] = r
    print(f"{name:20s} acc={r['accuracy']:.3f} prec={r['precision']:.3f} rec={r['recall']:.3f} f1={r['f1']:.3f} ({ms:.3f} ms/url)")
    if (r['recall'], r['f1']) > best_key:
        best, best_key, best_name = m, (r['recall'], r['f1']), name

rf = models['Random Forest']
imp = sorted(zip(FEATURE_NAMES, rf.feature_importances_), key=lambda t: -t[1])[:8]
joblib.dump({'model': best, 'features': FEATURE_NAMES, 'name': best_name}, 'model.joblib')
json.dump({'selected': best_name, 'dataset': a.csv, 'n_urls': kept, 'test_size': int(len(yte)),
           'models': report, 'top_features': imp}, open('metrics.json', 'w'), indent=2)
print('saved model.joblib (', best_name, ') and metrics.json; test set =', len(yte), 'URLs')
