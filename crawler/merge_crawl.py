"""
merge_crawl.py — crawl.jsonl + urls_dataset.csv → training/data/dataset.csv (id,url,text,label,timestamp,source).

  python merge_crawl.py --crawl crawl.jsonl --meta ../training/data/urls_dataset.csv

Фильтры (каждый считается и печатается — их нужно привести в тексте работы):
  - страница не загрузилась, статус >= 400, попытка скачать файл, слишком короткий текст;
  - нет чувствительного поля (расширение анализирует текст только при его наличии,
    значит и обучать нужно на таком же распределении; отключается --keep-no-sensitive);
  - страницы-«заглушки» (снят хостингом, парковка, предупреждение браузера): метка «фишинг» у них
    ложная — контента нет; список маркеров грубый, поправьте под свои данные;
  - редирект на другой хост (кит мог быть закрыт и перенаправлять на легитимный сайт);
  - дубликаты текста (фишинговые киты тиражируются: без дедупликации тест «подсматривает» train).
"""
import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

TAKEDOWN = [
    "account suspended", "this account has been suspended", "site can't be reached", "this site can’t be reached",
    "deceptive site ahead", "dangerous site", "domain is for sale", "buy this domain", "this domain may be for sale",
    "default web site page", "welcome to nginx", "apache2 ubuntu default page", "index of /", "404 not found",
    "403 forbidden", "access denied", "website is currently unavailable", "under construction",
    "сайт заблокирован", "аккаунт заблокирован хостингом", "домен продаётся", "домен продается", "страница не найдена",
    "доступ запрещён", "доступ запрещен",
]


def host_nowww(u):
    try:
        return (urlparse(u).hostname or "").lower().removeprefix("www.")
    except Exception:
        return ""


def norm_hash(t):
    t = re.sub(r"\d+", "0", t.lower())
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.sha1(t.encode("utf-8")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--crawl", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--out", default=str(Path(__file__).parent.parent / "training" / "data" / "dataset.csv"))
    ap.add_argument("--min-text", type=int, default=30)
    ap.add_argument("--keep-no-sensitive", action="store_true")
    ap.add_argument("--keep-cross-host", action="store_true")
    a = ap.parse_args()

    meta = pd.read_csv(a.meta).set_index("id")
    recs = [json.loads(l) for l in open(a.crawl, encoding="utf-8") if l.strip()]
    drops, kept, seen = Counter(), [], set()

    for r in recs:
        if not r.get("ok"):
            drops["не загрузилась/robots/guard"] += 1; continue
        if (r.get("status") or 0) >= 400:
            drops["HTTP >= 400"] += 1; continue
        if r.get("download_attempt"):
            drops["попытка скачивания"] += 1; continue
        text = (r.get("text") or "").strip()
        if len(text) < a.min_text:
            drops["слишком короткий текст"] += 1; continue
        if not a.keep_no_sensitive and not r.get("has_sensitive_field"):
            drops["нет чувствительного поля"] += 1; continue
        low = text.lower()
        if len(text) < 600 and any(m in low for m in TAKEDOWN):
            drops["страница-заглушка"] += 1; continue
        if not a.keep_cross_host and host_nowww(r["url"]) != host_nowww(r.get("final_url") or r["url"]):
            drops["редирект на другой хост"] += 1; continue
        h = (r["label"], norm_hash(text))
        if h in seen:
            drops["дубликат текста"] += 1; continue
        seen.add(h)
        base_id = r["id"].split("#")[0]
        ts = meta.loc[base_id, "timestamp"] if base_id in meta.index else ""
        kept.append({"id": r["id"], "url": r["url"], "text": text, "label": int(r["label"]), "timestamp": ts,
                     "source": meta.loc[base_id, "source"] if base_id in meta.index else ""})

    df = pd.DataFrame(kept)
    print(f"всего записей краулера: {len(recs)}; оставлено: {len(df)}")
    for k, v in drops.most_common():
        print(f"  отброшено — {k}: {v}")
    if len(df):
        print("итог по классам:", df["label"].value_counts().to_dict())
        # Метки времени легитимных синтетические (см. prepare_dataset.py); дубликаты id недопустимы
        assert not df["id"].duplicated().any()
        Path(a.out).parent.mkdir(exist_ok=True)
        df.to_csv(a.out, index=False, encoding="utf-8")
        print("записано", a.out)


if __name__ == "__main__":
    main()
