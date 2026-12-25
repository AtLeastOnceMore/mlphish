"""
inspect_model.py — что выучил наивный Байес: самые «фишинговые» и самые «легитимные» слова.

  python inspect_model.py [--top 30] [--min-count 5]

Смысл: найти артефакты сбора данных (языки, названия товаров, меню сайтов, баннеры cookies)
до того, как их примут за признаки фишинга. Показывает log-odds со сглаживанием по документной частоте.
"""
import argparse
import json
import math
from pathlib import Path

W = Path(__file__).parent.parent / "model" / "weights.json"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--min-count", type=int, default=5, help="не показывать токены реже N страниц")
    a = ap.parse_args()

    m = json.loads(W.read_text(encoding="utf-8"))
    nb = m["text_nb"]
    L, P = nb["classes"]["legit"]["counts"], nb["classes"]["phish"]["counts"]
    nl = sum(1 for _ in L), sum(1 for _ in P)
    tot = {c: nb["classes"][c]["total_tokens"] for c in ("legit", "phish")}
    rows = []
    for t in set(L) | set(P):
        l, p = L.get(t, 0), P.get(t, 0)
        if l + p < a.min_count:
            continue
        score = math.log((p + 1) / (tot["phish"] + nb["vocab_size"])) - math.log((l + 1) / (tot["legit"] + nb["vocab_size"]))
        rows.append((score, t, l, p))
    rows.sort()
    print(f"версия модели: {m.get('version')}; словарь: {nb['vocab_size']}; размер файла: {W.stat().st_size/1024:.1f} КБ")
    print(f"приоры: {nb['priors']}")
    print(f"\nСамые «ЛЕГИТИМНЫЕ» слова (log-odds, страниц legit/phish):")
    for sc, t, l, p in rows[: a.top]:
        print(f"  {t:<22} {sc:+.2f}  {l}/{p}")
    print(f"\nСамые «ФИШИНГОВЫЕ» слова:")
    for sc, t, l, p in rows[::-1][: a.top]:
        print(f"  {t:<22} {sc:+.2f}  {l}/{p}")


if __name__ == "__main__":
    main()
