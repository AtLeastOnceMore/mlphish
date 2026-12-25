"""
train_url_only.py — обучение и оценка URL-модели на data/urls_dataset.csv (PhishTank + Tranco).

  python train_url_only.py [--mode host|full] [--max-fpr-url 0.001] [--write]

Режим host (по умолчанию): все адреса сводятся к https://<хост без www>/ — потому что в Tranco
нет путей и схем, и на полных адресах модель просто выучила бы «есть путь → фишинг».
Режим full оставлен для демонстрации этого смещения; в weights.json он не пишется.

С --write обновляет в ../model/weights.json ТОЛЬКО url_logreg, url_mode, url_block_threshold и version.
Текстовая модель, мета-модель и их пороги остаются демонстрационными (в датасете нет текста),
поэтому итоговая модель — гибрид; это отражено в поле provenance.
"""
import argparse
import json
import sys
from collections import Counter

import numpy as np
import pandas as pd

import train_models as tm

DATA = tm.ROOT / "data" / "urls_dataset.csv"
REPORT = tm.ROOT / "eval_report_url.json"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["host", "full"], default="host")
    ap.add_argument("--max-fpr-url", type=float, default=0.001)
    ap.add_argument("--base-rate", type=float, default=0.005)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()

    df = pd.read_csv(DATA)
    df["canon"] = df["url"].map(lambda u: tm.canon_url(u, a.mode))
    df["feats"] = df["canon"].map(tm.url_features)
    df = df[df["feats"].notna()].reset_index(drop=True)
    df["host"] = df["url"].map(tm.host_of)
    y = df["label"].astype(int).values
    X = np.array(df["feats"].tolist(), dtype=float)

    # временное разбиение: train — первые 75 % по времени
    order = pd.to_datetime(df["timestamp"], utc=True).argsort().values
    cut = int(len(df) * 0.75)
    tr_i, te_i = order[:cut], order[cut:]
    # хосты теста не должны встречаться в train (иначе один домен «подсматривается»)
    te_hosts = set(df["host"].iloc[te_i])
    leak = df["host"].iloc[tr_i].isin(te_hosts).values
    tr_i = tr_i[~leak]
    print(f"[split] train={len(tr_i)} test={len(te_i)} (удалено из train из-за общих хостов с test: {int(leak.sum())})")
    ytr, yte = y[tr_i], y[te_i]
    print(f"[train] фишинг={int(ytr.sum())} легит={int((1-ytr).sum())}; [test] фишинг={int(yte.sum())} легит={int((1-yte).sum())}")

    # out-of-fold на train для выбора порога
    oof = np.zeros(len(tr_i))
    groups = df["host"].iloc[tr_i].values
    for f, v in tm.make_folds(ytr, groups, 5):
        oof[v] = tm.fit_logreg(X[tr_i][f], ytr[f]).predict_proba(X[tr_i][v])[:, 1]
    url_block = tm.choose_threshold(ytr, oof, a.max_fpr_url, 0.8, 0.99)

    clf = tm.fit_logreg(X[tr_i], ytr)
    p_te = clf.predict_proba(X[te_i])[:, 1]
    ev = tm.evaluate(yte, p_te, url_block, a.base_rate)
    ev05 = tm.evaluate(yte, p_te, 0.5, a.base_rate)

    names = ["u1 длина", "u2 точки", "u3 дефисы", "u4 _", "u5 %", "u6 цифры", "u7 макс.сегмент пути",
             "u8 IP", "u9 @", "u10 https", "u11 поддомены"]
    report = {
        "mode": a.mode, "split": "temporal 75/25 + хосты теста исключены из train",
        "n_train": int(len(tr_i)), "n_test": int(len(te_i)),
        "url_block_threshold": url_block, "target_fpr": a.max_fpr_url,
        "at_url_block_threshold": ev, "at_0.5": ev05,
        "coefficients": dict(zip(names, [round(float(c), 4) for c in clf.coef_[0]])),
        "intercept": float(clf.intercept_[0]),
        "caveats": [
            "Легитимные адреса из Tranco — только домены; фишинг из PhishTank — реальные URL.",
            "Метка времени легитимных синтетическая (см. prepare_dataset.py).",
            "Фишинг на хостах из топ-100k Tranco исключён (его URL-признаки принципиально не различают).",
            "Доля фишинга в обучении ~33 %, в реальном потоке — доли процента: смотрите ppv_at_base_rate.",
            "Признаки только лексические; без TLD, возраста домена, сходства с брендами.",
        ],
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    c = ev["confusion"]
    print(f"[порог url_block={url_block:.3f}] confusion={c}")
    print(f"  recall={ev['recall']:.3f} FPR={ev['fpr']:.5f} precision={ev['precision']} ROC-AUC={ev['roc_auc']:.4f} PR-AUC={ev['pr_auc']:.4f} "
          f"Brier={ev['brier']:.4f} ECE={ev['ece_10bins']:.4f}")
    ppv = ev[f"ppv_at_base_rate_{a.base_rate}"]
    print(f"  PPV при доле фишинга {a.base_rate:.1%}: {ppv}")
    print("  коэффициенты:", report["coefficients"])

    if a.write:
        if a.mode != "host":
            sys.exit("--write разрешён только для режима host")
        w = json.loads(tm.OUT_PATH.read_text(encoding="utf-8"))
        w["version"] = int(w.get("version", 1)) + 1
        w["url_logreg"] = tm.logreg_dict(clf)
        w["url_mode"] = "host"
        w["url_block_threshold"] = url_block
        w["provenance"] = ("url_logreg: PhishTank+Tranco (режим host), text_nb/meta_logreg/threshold/warn_threshold: "
                           "ДЕМОНСТРАЦИОННЫЕ (нет текстов) — гибридная модель")
        tm.OUT_PATH.write_text(json.dumps(w, ensure_ascii=False, indent=2), encoding="utf-8")
        print("weights.json обновлён, версия", w["version"])


if __name__ == "__main__":
    main()
