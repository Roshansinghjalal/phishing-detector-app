import re
from urllib.parse import urlparse
import pandas as pd


def extract_features(url: str) -> pd.DataFrame:
    # Normalize URL
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.netloc
    path = parsed.path

    features = {}

    features['length_url'] = len(url)
    features['length_hostname'] = len(hostname)
    features['nb_dots'] = url.count('.')
    features['nb_hyphens'] = url.count('-')
    features['nb_at'] = url.count('@')
    features['nb_qm'] = url.count('?')
    features['nb_and'] = url.count('&')
    features['nb_or'] = url.count('|')
    features['nb_eq'] = url.count('=')
    features['nb_underscore'] = url.count('_')
    features['nb_tilde'] = url.count('~')
    features['nb_percent'] = url.count('%')
    features['nb_slash'] = url.count('/')
    features['nb_star'] = url.count('*')
    features['nb_colon'] = url.count(':')
    features['nb_comma'] = url.count(',')
    features['nb_semicolumn'] = url.count(';')
    features['nb_dollar'] = url.count('$')
    features['nb_space'] = url.count(' ')
    features['nb_www'] = url.lower().count('www')
    features['nb_com'] = url.lower().count('.com')
    features['nb_dslash'] = url.count('//')

    digits_url = sum(c.isdigit() for c in url)
    digits_host = sum(c.isdigit() for c in hostname)

    features['ratio_digits_url'] = digits_url / len(url) if len(url) > 0 else 0
    features['ratio_digits_host'] = digits_host / len(hostname) if len(hostname) > 0 else 0

    features['tld_in_path'] = 1 if re.search(r'\.(com|net|org|info|biz)', path.lower()) else 0
    features['tld_in_subdomain'] = 1 if '.' in hostname.split('.')[0] else 0
    features['abnormal_subdomain'] = 1 if hostname.count('.') > 3 else 0

    suspicious_words = ['login', 'verify', 'update', 'bank', 'secure', 'account', 'free', 'bonus']
    features['phish_hints'] = sum(1 for word in suspicious_words if word in url.lower())

    shorteners = ['bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'ow.ly']
    features['shortening_service'] = 1 if any(s in url.lower() for s in shorteners) else 0

    features['https_token'] = 1 if 'https' in hostname.lower() else 0

    return pd.DataFrame([features])
