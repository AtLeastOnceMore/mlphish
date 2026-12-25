"""Генерирует tests/parity.json: эталон Python для сверки с JS (признаки URL, токены, ratio)."""
import json
from pathlib import Path
import train_models as t

URLS = [
    "http://192.168.1.5/secure-login/verify-account?user=confirm",
    "https://www.google.com/signin", "https://a.b.example.co.uk/x_y/z-1%20",
    "https://www.example.com.br/", "http://notbit.ly/abc", "http://bit.ly/abc",
    "https://github.com/", "http://[2001:db8::1]/login", "http://user@evil.example.org/",
]
TEXTS = [
    "Срочно подтвердите пароль! Ваш аккаунт заблокирован.",
    "Please verify your password immediately, account suspended",
    "constructor toString hasOwnProperty __proto__ обычный текст",
    "Вход в личный кабинет: логин и пароль",
]
out = {
    "urls": {u: t.url_features(u) for u in URLS},
    "canon_host": {u: t.canon_url(u, "host") for u in URLS + ["https://WWW.Example.COM:8443/a/b?x=1", "http://xn--80ak6aa92e.com/p", "http://пример.рф/x"]},
    "texts": {x: {"tokens": t.preprocess(x), "ratio": t.bounded_ratio(x)} for x in TEXTS},
}
p = Path(__file__).parent.parent / "tests" / "parity.json"
p.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
print("записано", p)
