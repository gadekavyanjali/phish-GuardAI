"""URL feature extraction for PhishGuard AI (same features described in the report)."""
import math
import re
from urllib.parse import urlparse

SUS_WORDS = ['login', 'signin', 'verify', 'secure', 'account', 'update', 'bank', 'confirm', 'otp',
             'upi', 'kyc', 'password', 'wallet', 'free', 'prize', 'blocked', 'suspend', 'paytm', 'refund']
BAD_TLDS = ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'work', 'zip', 'icu', 'buzz', 'rest']
SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy']
BRANDS = ['paypal', 'sbi', 'hdfc', 'icici', 'axis', 'google', 'amazon', 'paytm', 'phonepe', 'netflix',
          'microsoft', 'apple', 'facebook', 'instagram', 'flipkart']

FEATURE_NAMES = ['url_length', 'host_length', 'path_length', 'query_length', 'num_dots', 'num_subdomain_dots',
                 'num_hyphens_host', 'num_digits_host', 'digit_ratio', 'num_special', 'has_at', 'has_ip',
                 'https', 'sus_word_count', 'bad_tld', 'shortener', 'punycode', 'brand_mismatch',
                 'double_slash_path', 'host_entropy']


def parse(raw):
    s = raw.strip()
    had_scheme = bool(re.match(r'^[a-z][a-z0-9+.-]*://', s, re.I))
    if not had_scheme:
        s = 'http://' + s
    try:
        u = urlparse(s)
        host = (u.hostname or '').lower()
    except ValueError:
        return None
    if not host:
        return None
    return u, host, had_scheme


def reg_domain(host):
    p = host.split('.')
    if len(p) <= 2:
        return host
    two = '.'.join(p[-2:])
    return '.'.join(p[-3:]) if re.match(r'^(co|com|org|net|ac|gov|edu)\.[a-z]{2}$', two) else two


def entropy(s):
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def extract(raw):
    """Return (feature dict, extras dict) or None if the URL cannot be parsed."""
    parsed = parse(raw)
    if not parsed:
        return None
    u, host, had_scheme = parsed
    full = raw.strip()
    lower = full.lower()
    is_ip = bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host)) or host.startswith('[')
    rd = reg_domain(host)
    label = rd.split('.')[0]
    found = [w for w in SUS_WORDS if w in lower]
    brand = next((b for b in BRANDS if b in host and label != b), None)
    digits_host = sum(c.isdigit() for c in host.replace('.', ''))
    f = {
        'url_length': len(full),
        'host_length': len(host),
        'path_length': len(u.path),
        'query_length': len(u.query),
        'num_dots': full.count('.'),
        'num_subdomain_dots': host.count('.'),
        'num_hyphens_host': host.count('-'),
        'num_digits_host': digits_host,
        'digit_ratio': digits_host / max(1, len(host)),
        'num_special': sum(full.count(c) for c in '?&=%_~'),
        'has_at': int('@' in full),
        'has_ip': int(is_ip),
        'https': int(u.scheme == 'https'),
        'sus_word_count': len(found),
        'bad_tld': int((not is_ip) and host.split('.')[-1] in BAD_TLDS),
        'shortener': int(rd in SHORTENERS),
        'punycode': int('xn--' in host),
        'brand_mismatch': int(brand is not None),
        'double_slash_path': int('//' in u.path),
        'host_entropy': entropy(host),
    }
    extras = {'host': host, 'reg_domain': rd, 'brand': brand, 'found': found,
              'had_scheme': had_scheme, 'tld': host.split('.')[-1]}
    return f, extras


def explain(f, ex):
    """Plain-language reasons (the 'explainable' part of the project). Returns list of (bad, text)."""
    r = []
    if not f['https']:
        r.append((True, 'Link does not use HTTPS, so traffic is not encrypted.' if ex['had_scheme']
                  else 'No HTTPS given. The link would load over plain HTTP.'))
    else:
        r.append((False, 'Uses HTTPS.'))
    if f['has_ip']:
        r.append((True, 'An IP address is used instead of a domain name.'))
    if f['has_at']:
        r.append((True, 'Contains an @ symbol, which can hide the real destination.'))
    n = f['url_length']
    if n > 75:
        r.append((True, f'Very long URL ({n} characters).'))
    elif n > 54:
        r.append((True, f'Fairly long URL ({n} characters).'))
    else:
        r.append((False, f'URL length is normal ({n} characters).'))
    if not f['has_ip'] and f['num_subdomain_dots'] > 3:
        r.append((True, f"Too many sub-domains ({f['num_subdomain_dots']} dots in the host name)."))
    if f['num_hyphens_host'] >= 2:
        r.append((True, f"Many hyphens in the domain ({f['num_hyphens_host']}), common in fake look-alike domains."))
    if ex['found']:
        r.append((True, 'Suspicious words found: ' + ', '.join(ex['found'][:5]) + '.'))
    if f['bad_tld']:
        r.append((True, f"Domain ends in .{ex['tld']}, a TLD often abused for phishing."))
    if f['shortener']:
        r.append((True, 'URL shortener hides the real destination.'))
    if f['punycode']:
        r.append((True, 'Punycode domain, possible look-alike characters.'))
    if f['brand_mismatch']:
        r.append((True, f"Mentions \"{ex['brand']}\" but the real domain is {ex['reg_domain']}, a possible brand impersonation."))
    if f['double_slash_path']:
        r.append((True, 'Double slash inside the path, a redirect trick.'))
    if not f['has_ip'] and f['num_digits_host'] >= 4:
        r.append((True, 'Many digits in the domain name.'))
    if not any(b for b, _ in r):
        r.append((False, 'No suspicious patterns found in the link.'))
    return r
