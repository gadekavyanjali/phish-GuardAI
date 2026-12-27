"""Builds a SYNTHETIC labelled URL dataset so the prototype can train offline.
It is NOT PhishTank/UCI data. For real results run:  python train.py --csv your_data.csv
(CSV columns: url,label  with label 1 = phishing, 0 = legitimate)."""
import random
import csv
import sys

R = random.Random(42)
LEGIT = ['google.com', 'wikipedia.org', 'github.com', 'amazon.in', 'flipkart.com', 'sbi.co.in', 'hdfcbank.com',
         'icicibank.com', 'microsoft.com', 'apple.com', 'netflix.com', 'paytm.com', 'phonepe.com', 'irctc.co.in',
         'snist.ac.in', 'jntuh.ac.in', 'python.org', 'stackoverflow.com', 'youtube.com', 'linkedin.com',
         'nptel.ac.in', 'bbc.com', 'thehindu.com', 'zomato.com', 'swiggy.com', 'coursera.org', 'mit.edu']
SUBS = ['', '', '', 'www.', 'www.', 'accounts.', 'mail.', 'support.', 'docs.', 'm.']
PATHS = ['', '/', '/about', '/products/item-%d', '/wiki/%s', '/search?q=%s', '/login', '/account/settings',
         '/courses/%s/overview', '/news/2026/%02d/%s', '/help/contact', '/user/%s/repos', '/signin']
WORDS = ['python', 'security', 'network', 'machine-learning', 'exam', 'results', 'news', 'phishing', 'cricket',
         'recipe', 'travel', 'laptop', 'notes', 'syllabus']
BRANDS = ['paypal', 'sbi', 'hdfc', 'icici', 'google', 'amazon', 'paytm', 'phonepe', 'netflix', 'microsoft',
          'apple', 'flipkart', 'axis']
SUS = ['login', 'verify', 'secure', 'account', 'update', 'kyc', 'otp', 'upi', 'confirm', 'bank', 'wallet',
       'refund', 'blocked', 'suspend', 'password', 'free', 'prize']
TLDS = ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'work', 'icu', 'buzz', 'rest']
SAFE_TLDS = ['com', 'in', 'net', 'org', 'co.in', 'info', 'online', 'site']
SHORT = ['bit.ly', 'tinyurl.com', 'cutt.ly', 'rb.gy', 'is.gd']


def rnd(n=6):
    return ''.join(R.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(n))


def legit():
    d = R.choice(LEGIT)
    p = R.choice(PATHS)
    if '%d' in p:
        p = p % R.randint(1, 99999)
    elif p.count('%02d') and '%s' in p:
        p = p % (R.randint(1, 12), R.choice(WORDS))
    elif '%s' in p:
        p = p % R.choice(WORDS)
    u = R.choice(['https://', 'https://', 'https://', 'http://']) + R.choice(SUBS) + d + p
    if R.random() < 0.12:  # long tracking query on legit sites
        u += ('&' if '?' in u else '?') + f'utm_source={rnd(8)}&utm_campaign={rnd(10)}&ref={rnd(6)}'
    return u


def phish():
    b, kind = R.choice(BRANDS), R.random()
    s1, s2 = R.choice(SUS), R.choice(SUS)
    tld = R.choice(TLDS if R.random() < .7 else SAFE_TLDS)
    if kind < .25:
        host = f'{s1}-{b}-{s2}.{tld}'
    elif kind < .45:
        host = f'{b}.{s1}.{rnd(5)}-{s2}.{tld}'
    elif kind < .55:
        host = '.'.join(str(R.randint(1, 255)) for _ in range(4))
    elif kind < .65:
        return f'http://{b}.{s1}-{rnd(4)}.{R.choice(TLDS)}@{R.choice(SHORT)}/{rnd(5)}'
    elif kind < .75:
        return f'http://{R.choice(SHORT)}/{rnd(6)}'
    elif kind < .88:  # harder: HTTPS, clean looking domain, brand in path
        host = f'{rnd(8)}.{R.choice(SAFE_TLDS)}'
        return f'https://{host}/{b}/{s1}/{s2}.php?id={R.randint(1, 9999)}'
    else:
        host = f'{b}{R.randint(10, 9999)}.{R.choice(SAFE_TLDS)}'
    scheme = R.choice(['http://', 'http://', 'https://'])
    return scheme + host + f'/{s1}/{s2}?acct={R.randint(1, 999)}&otp=now'


def build(n=4000):
    rows = [(legit(), 0) for _ in range(n // 2)] + [(phish(), 1) for _ in range(n // 2)]
    for i, (u, y) in enumerate(rows):          # 2% label noise, like real-world mislabels
        if R.random() < .02:
            rows[i] = (u, 1 - y)
    R.shuffle(rows)
    return rows


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else 'data/synthetic_urls.csv'
    import os
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(['url', 'label'])
        w.writerows(build())
    print('wrote', out)
