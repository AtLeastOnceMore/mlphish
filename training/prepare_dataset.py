"""
prepare_dataset.py — превращает выгрузки PhishTank и Tranco в training/data/urls_dataset.csv.

  python prepare_dataset.py --phish verified_online.csv --tranco tranco.csv [--ratio 2] [--seed 42]

Выход: id,url,text,label,timestamp,source,timestamp_synthetic
  label=1  — verified_online PhishTank (url, submission_time)
  label=0  — выборка из Tranco (только домены, БЕЗ путей), url = https://<домен>/

Ограничения данных (важно для интерпретации результатов):
  1. В обоих источниках НЕТ текста страниц → колонка text пуста. Текстовую модель и стекинг
     на этих данных обучить нельзя (нужен краулинг в изолированной среде либо датасет с HTML).
  2. Tranco содержит только домены, у фишинга есть пути и параметры. Поэтому у легитимных URL
     пути пустые — признаки длины/пути тривиально отделяют классы. train_url_only.py по умолчанию
     сводит ВСЕ адреса к виду https://<хост>/ (режим host), чтобы сравнение было честным.
  3. У Tranco нет времени; timestamp легитимных примеров — случайная выборка из распределения
     submission_time фишинга (timestamp_synthetic=1). Нужна только чтобы временное разбиение
     сохраняло оба класса в train и test; для легитимных класса это не настоящая хронология.
  4. Фишинговые URL, чей хост входит в топ-100k Tranco (shorturl.at, крупные хостинги и облака),
     удаляются: хост не может иметь обе метки. Это убирает трудные случаи — злоупотребление
     легитимными сервисами, которые URL-признаки по определению не различают. Число выводится.
"""
import argparse
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import pandas as pd

OUT = Path(__file__).parent / "data" / "urls_dataset.csv"


def host_of(u):
    try:
        return (urlparse(u).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phish", required=True)
    ap.add_argument("--tranco", required=True)
    ap.add_argument("--ratio", type=float, default=2.0, help="легитимных на один фишинговый")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)

    ph = pd.read_csv(a.phish)
    n0 = len(ph)
    ph = ph[ph["verified"].eq("yes")]
    ph = ph[ph["url"].str.match(r"^https?://", na=False)].drop_duplicates("url")
    ph["host"] = ph["url"].map(host_of)
    ph = ph[ph["host"] != ""]

    tr = pd.read_csv(a.tranco, header=None, names=["rank", "domain"])
    tr["domain"] = tr["domain"].astype(str).str.lower().str.strip()
    # Конфликт меток: хост фишинга (без www.) входит в топ-N Tranco (крупные сервисы, хостинги,
    # сокращатели). Такие фишинг-URL убираем; хосты за пределами топ-N (в т.ч. взломанные
    # мелкие сайты) остаются, а сами эти домены исключаются из легитимной выборки ниже.
    TOP_N = 100_000
    top_hosts = set(tr.loc[tr["rank"] <= TOP_N, "domain"])
    ph["host_nowww"] = ph["host"].str.replace(r"^www\.", "", regex=True)
    conflict = ph["host_nowww"].isin(top_hosts)
    print(f"фишинг: исходно {n0}, после фильтров {len(ph)}, "
          f"удалено (хост в топ-{TOP_N} Tranco): {int(conflict.sum())}")
    ph = ph[~conflict].copy()
    tr = tr[~tr["domain"].isin(set(ph["host_nowww"]))]  # домен с фишингом не считаем легитимным

    n_leg = int(len(ph) * a.ratio)
    # половина выборки из топ-100k, половина из остального списка (популярные бренды чаще эксплуатируются)
    top = tr[tr["rank"] <= 100_000]
    rest = tr[tr["rank"] > 100_000]
    k1 = min(n_leg // 2, len(top))
    k2 = min(n_leg - k1, len(rest))
    leg = pd.concat([top.sample(k1, random_state=a.seed), rest.sample(k2, random_state=a.seed)])

    ph_out = pd.DataFrame({
        "id": "phish-" + ph["phish_id"].astype(str),
        "url": ph["url"], "text": "", "label": 1,
        "timestamp": ph["submission_time"], "source": "phishtank", "timestamp_synthetic": 0,
    })
    pool = pd.to_datetime(ph["submission_time"], utc=True).reset_index(drop=True)
    leg_ts = pool.iloc[rng.integers(0, len(pool), size=len(leg))].dt.strftime("%Y-%m-%dT%H:%M:%S+00:00").values
    leg_out = pd.DataFrame({
        "id": "tranco-" + leg["rank"].astype(str),
        "url": "https://" + leg["domain"] + "/", "text": "", "label": 0,
        "timestamp": leg_ts, "source": "tranco", "timestamp_synthetic": 1,
    })
    out = pd.concat([ph_out, leg_out], ignore_index=True).sample(frac=1, random_state=a.seed)
    OUT.parent.mkdir(exist_ok=True)
    out.to_csv(OUT, index=False, encoding="utf-8")
    print(f"записано {OUT}: фишинг={len(ph_out)}, легитимных={len(leg_out)}")
    print(f"период фишинга: {ph['submission_time'].min()} … {ph['submission_time'].max()}")


if __name__ == "__main__":
    main()
