"""Inference: URL or message -> verdict, confidence, plain-language reasons."""
import re
import time
import joblib
from features import extract, explain

_bundle = joblib.load('model.joblib')
MODEL, NAMES = _bundle['model'], _bundle['features']
CUES = ['urgent', 'immediately', 'within 24', 'blocked', 'suspended', 'kyc', 'otp', 'click here',
        'verify', 'prize', 'winner', 'expire', 'refund']


def scan_url(raw):
    e = extract(raw)
    if not e:
        return None
    f, ex = e
    p = float(MODEL.predict_proba([[f[k] for k in NAMES]])[0][1])
    return {'raw': raw.strip(), 'p': p, 'features': {
        'len': f['url_length'], 'dots': f['num_dots'], 'at': bool(f['has_at']), 'ip': bool(f['has_ip']),
        'https': bool(f['https']), 'words': f['sus_word_count']},
        'reasons': [{'bad': b, 'text': t} for b, t in explain(f, ex)]}


def scan(text, mode='url'):
    t0 = time.perf_counter()
    text = text.strip()
    if mode == 'url':
        res = scan_url(text)
        if not res:
            return {'error': 'That does not look like a valid URL.'}
        extra = None
    else:
        urls = re.findall(r'(?:https?://|www\.)[^\s<>"\']+', text, re.I)
        results = [r for r in map(scan_url, urls) if r]
        res = max(results, key=lambda r: r['p']) if results else {
            'raw': text, 'p': 0.05, 'reasons': [],
            'features': {'len': len(text), 'dots': 0, 'at': False, 'ip': False, 'https': True, 'words': 0}}
        cues = [c for c in CUES if c in text.lower()]
        if cues:  # simple rule layer for scam wording, combined with the URL model's probability
            cue_p = min(0.9, 0.2 * len(cues))
            res['p'] = 1 - (1 - res['p']) * (1 - cue_p)
            res['reasons'].insert(0, {'bad': True, 'text': 'Message uses pressure or scam wording: ' + ', '.join(cues[:5]) + '.'})
        if not any(r['bad'] for r in res['reasons']):
            res['reasons'].append({'bad': False, 'text': 'No links or scam wording found.'})
        extra = f'{len(urls)} link(s) found' if urls else 'no link found'
    res['score'] = round(res['p'] * 100)
    res['ms'] = max(1, round((time.perf_counter() - t0) * 1000))
    res['extra'] = extra
    res['model'] = _bundle['name']
    return res


if __name__ == '__main__':
    import sys
    for u in sys.argv[1:] or ['https://www.wikipedia.org/wiki/Phishing',
                              'http://secure-login.sbi-kyc-update.xyz/verify?acct=1&otp=now']:
        r = scan(u)
        print(f"{'PHISHING' if r['p'] >= .5 else 'SAFE':9s} {r['p']:.2f}  {u}")
