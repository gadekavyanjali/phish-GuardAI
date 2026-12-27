# PhishGuard AI: working prototype

Python + scikit-learn phishing detector with a web interface.

## Run
    pip install -r requirements.txt
    python make_dataset.py      # synthetic demo data (skip if you have real data)
    python train.py             # trains Random Forest + Logistic Regression, writes model.joblib, metrics.json
    python app.py               # open http://127.0.0.1:5000
    python predict.py <url>     # command-line check
    streamlit run streamlit_app.py   # optional Streamlit UI

## Use real data (needed for your report)
Download PhishTank (phishing) and a legitimate list (e.g. Tranco/UCI), build a CSV with columns `url,label`
(1 = phishing, 0 = legitimate), then: `python train.py --csv path/to/data.csv`.
The "Model metrics" page and metrics.json then show your real results.

## Files
features.py (20 URL features + plain-language reasons) | train.py | predict.py | app.py (Flask API) | templates/index.html (UI)

## Limits
- Demo data is synthetic, so its ~97% scores are NOT a real-world result.
- Domain age (WHOIS) is not implemented.
- Message mode adds a simple keyword rule layer on top of the URL model.
