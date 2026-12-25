"""
train_models.py — обучение и честная оценка AntiPhish-ML.

Вход: data/dataset.csv, колонки
    id         — ключ сайта (уникальный; URL и текст связаны ЭТИМ ключом, а не позицией строки)
    url, text  — адрес и текст страницы (как собирает content.js)
    label      — 1 = фишинг, 0 = легитимный
    timestamp  — (необязательно) ISO-дата первого появления; если есть, тестовая выборка
                 берётся по времени (последние 25 %), иначе стратифицированно.

Что исправлено по замечаниям рецензии:
  * стекинг на out-of-fold предсказаниях (мета-модель не видит ответов базовых моделей,
    обученных на тех же строках); группы фолдов — хосты, чтобы один домен не попал в train и val;
  * мета-вход: [y_url, y_text, ratio] (u8/u10 убраны — дублировали URL-модель);
  * ratio = x2/(x1+x2+1) ограничен;
  * пороги выбираются по FPR на out-of-fold предсказаниях, а не вручную;
  * отчёт: матрица ошибок, Precision/Recall/F1, ROC-AUC, PR-AUC, Brier, ECE,
    доверительный интервал Клоппера-Пирсона, PPV при реальной базовой частоте, абляция;
  * списки суффиксов/лексиконов читаются из ../model/config.json (общие с JS).

Запуск:  python train_models.py [--version N] [--max-fpr 0.01]
Результат: ../model/weights.json и eval_report.json
ВАЖНО: на демонстрационных 20 строках цифры НЕ имеют статистического смысла.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from scipy.stats import beta as beta_dist
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, brier_score_loss,
                             confusion_matrix, roc_auc_score)
from sklearn.model_selection import (StratifiedGroupKFold, StratifiedKFold,
                                     train_test_split)

ROOT = Path(__file__).parent
MODEL_DIR = ROOT.parent / "model"
DATA = ROOT / "data" / "dataset.csv"
OUT_PATH = MODEL_DIR / "weights.json"
REPORT_PATH = ROOT / "eval_report.json"

CFG = json.loads((MODEL_DIR / "config.json").read_text(encoding="utf-8"))
STOPWORDS = set(json.loads((MODEL_DIR / "stopwords_ru.json").read_text(encoding="utf-8"))) | \
            set(json.loads((MODEL_DIR / "stopwords_en.json").read_text(encoding="utf-8")))
SUFFIXES = sorted(CFG["suffixes"], key=len, reverse=True)
SHORTENERS = set(CFG["shorteners"])
MULTIPART = set(CFG["multipart_suffixes"])
CLIP = tuple(CFG["prob_clip"])
MAX_TOKENS = CFG["max_tokens"]
LAM = 0.1  # λ из раздела 2.4.2; C = 1/λ
META_FEATURES = ["yUrl", "yText", "ratio"]

# ---------------- текст (зеркало lib/textPreprocessing.js) ----------------

CYR = re.compile(r"[а-яё]")


def light_stem(w: str) -> str:
    w = w.lower()
    if len(w) <= 3 or not CYR.search(w):
        return w
    for suf in SUFFIXES:
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            return w[: len(w) - len(suf)]
    return w


def tokenize(text: str):
    return re.findall(r"[а-яёa-z]+", str(text).lower())


def preprocess(text: str):
    out = []
    for raw in tokenize(text):
        if len(raw) <= 1:
            continue
        t = light_stem(raw)
        if len(t) > 1 and t not in STOPWORDS:
            out.append(t)
            if len(out) >= MAX_TOKENS:
                break
    return out


def phrase_count(text: str, phrases) -> int:
    low = str(text).lower()
    total = 0
    for p in phrases:
        needle = p.lower()
        start = 0
        while needle:
            i = low.find(needle, start)
            if i == -1:
                break
            total += 1
            start = i + len(needle)
    return total


def bounded_ratio(text: str) -> float:
    x1 = phrase_count(text, CFG["urgency_words"])
    x2 = phrase_count(text, CFG["security_words"])
    return x2 / (x1 + x2 + 1)


# ---------------- URL (зеркало lib/urlFeatures.js) ----------------

def is_ip(h: str) -> bool:
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", h or "")) or \
        (":" in (h or "") and bool(re.match(r"^[0-9a-fA-F:]+$", h)))


def count_subdomains(host: str) -> int:
    if not host or is_ip(host):
        return 0
    labels = host.split(".")
    if len(labels) < 2:
        return 0
    suffix_labels = 2 if ".".join(labels[-2:]) in MULTIPART else 1
    return max(len(labels) - suffix_labels - 1, 0)


def url_features(url: str):
    if "://" not in url:
        return None  # как в JS: new URL() без схемы бросает исключение
    try:
        p = urlparse(url)
    except Exception:
        return None
    host = (p.hostname or "").lower().rstrip(".")
    segs = [s for s in (p.path or "").split("/") if s]
    return [
        len(url), url.count("."), url.count("-"), url.count("_"), url.count("%"),
        sum(c in "0123456789" for c in url),
        max((len(s) for s in segs), default=0),
        1 if is_ip(host) else 0,
        1 if "@" in url else 0,
        1 if p.scheme == "https" else 0,
        count_subdomains(host),
    ]


def canon_url(url: str, mode: str) -> str:
    """Режим 'host': https://<хост без www>/ — зеркало canonicalizeUrl() в lib/urlFeatures.js."""
    if mode != "host":
        return url
    try:
        h = (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return url
    if not h:
        return url
    try:
        h = h.encode("idna").decode("ascii")  # как punycode в JS URL
    except Exception:
        pass
    if h.startswith("www."):
        h = h[4:]
    if ":" in h:
        h = f"[{h}]"
    return f"https://{h}/"


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


# ---------------- модели ----------------

def sigmoid(z):
    return 1 / (1 + np.exp(-z))


def fit_logreg(X, y):
    clf = LogisticRegression(C=1 / LAM, max_iter=2000)
    clf.fit(X, y)
    return clf


def logreg_dict(clf):
    return {"beta0": float(clf.intercept_[0]), "beta": [float(b) for b in clf.coef_[0]]}


def fit_nb(token_lists, y, alpha=1.0, hosts=None, min_hosts=1, max_vocab=None):
    """Бинарный (по документу) multinomial NB: каждый токен учитывается один раз на документ.

    min_hosts — оставлять токен только если он встретился минимум на N разных хостах
    (убирает названия товаров и бренды одного сайта); max_vocab — оставить N самых частых.
    """
    from collections import defaultdict
    counts = {"legit": Counter(), "phish": Counter()}
    n = {"legit": 0, "phish": 0}
    host_sets = defaultdict(set)
    for i, (toks, lab) in enumerate(zip(token_lists, y)):
        cls = "phish" if int(lab) == 1 else "legit"
        uniq = set(toks)
        counts[cls].update(uniq)
        n[cls] += 1
        if hosts is not None:
            for t in uniq:
                host_sets[t].add(hosts[i])
    vocab = set(counts["legit"]) | set(counts["phish"])
    if hosts is not None and min_hosts > 1:
        vocab = {t for t in vocab if len(host_sets[t]) >= min_hosts}
    if max_vocab and len(vocab) > max_vocab:
        df = {t: counts["legit"][t] + counts["phish"][t] for t in vocab}
        vocab = set(sorted(vocab, key=lambda t: (-df[t], t))[:max_vocab])
    kept = {c: {t: v for t, v in counts[c].items() if t in vocab} for c in counts}
    total = n["legit"] + n["phish"]
    return {
        "alpha": alpha, "binary": True, "vocab_size": max(len(vocab), 1),
        "priors": {"legit": n["legit"] / total, "phish": n["phish"] / total},
        "classes": {c: {"total_tokens": int(sum(kept[c].values())), "counts": kept[c]} for c in kept},
    }


def nb_predict(tokens, m):
    logp = {c: np.log(m["priors"][c]) for c in ("legit", "phish")}
    seen = set()
    for t in tokens:
        if t in seen:
            continue
        seen.add(t)
        if t not in m["classes"]["legit"]["counts"] and t not in m["classes"]["phish"]["counts"]:
            continue  # вне словаря — пропускаем (как в JS)
        for c in logp:
            cnt = m["classes"][c]["counts"].get(t, 0)
            logp[c] += np.log((cnt + m["alpha"]) / (m["classes"][c]["total_tokens"] + m["alpha"] * m["vocab_size"]))
    mx = max(logp.values())
    e = {c: np.exp(v - mx) for c, v in logp.items()}
    return float(np.clip(e["phish"] / (e["legit"] + e["phish"]), *CLIP))


def meta_row(y_url, y_text, ratio):
    return [float(np.clip(y_url, *CLIP)), float(y_text), float(ratio)]


# ---------------- метрики ----------------

def clopper_pearson(k, n, a=0.05):
    if n == 0:
        return (float("nan"), float("nan"))
    lo = 0.0 if k == 0 else beta_dist.ppf(a / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta_dist.ppf(1 - a / 2, k + 1, n - k)
    return (float(lo), float(hi))


def ece(y, p, bins=10):
    y, p = np.asarray(y), np.asarray(p)
    edges = np.linspace(0, 1, bins + 1)
    tot = 0.0
    for i in range(bins):
        m = (p > edges[i]) & (p <= edges[i + 1]) if i else (p >= edges[0]) & (p <= edges[1])
        if m.any():
            tot += m.mean() * abs(y[m].mean() - p[m].mean())
    return float(tot)


def safe_auc(fn, y, p):
    return float(fn(y, p)) if len(set(y)) == 2 else None


def choose_threshold(y, p, max_fpr, lo, hi):
    """Наименьший порог, при котором FPR <= max_fpr на (out-of-fold) предсказаниях."""
    y, p = np.asarray(y), np.asarray(p)
    neg = max(int((y == 0).sum()), 1)
    for t in sorted(set(p.tolist()) | {0.5}):
        if ((p > t) & (y == 0)).sum() / neg <= max_fpr:
            return float(min(max(t, lo), hi))
    return hi


def evaluate(y, p, thr, base_rate=0.005):
    y = np.asarray(y)
    pred = (np.asarray(p) > thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    ppv = None
    if rec is not None and fpr is not None and (rec * base_rate + fpr * (1 - base_rate)) > 0:
        ppv = rec * base_rate / (rec * base_rate + fpr * (1 - base_rate))
    acc_ci = clopper_pearson(int(tp + tn), int(len(y)))
    return {
        "n_test": int(len(y)), "threshold": thr,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": (tp + tn) / len(y), "accuracy_ci95_clopper_pearson": acc_ci,
        "precision": prec, "recall": rec, "f1": f1, "fpr": fpr,
        "roc_auc": safe_auc(roc_auc_score, y, p), "pr_auc": safe_auc(average_precision_score, y, p),
        "brier": float(brier_score_loss(y, p)), "ece_10bins": ece(y, p),
        f"ppv_at_base_rate_{base_rate}": ppv,
    }


# ---------------- основной конвейер ----------------

def make_folds(y, groups, n_splits):
    try:
        return list(StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=42).split(np.zeros(len(y)), y, groups))
    except ValueError:
        return list(StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42).split(np.zeros(len(y)), y))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", type=int, default=2, help="версия модели (монотонно растёт; защита от отката)")
    ap.add_argument("--max-fpr", type=float, default=0.01, help="целевой FPR для итогового порога")
    ap.add_argument("--max-fpr-url", type=float, default=0.001, help="целевой FPR для быстрой URL-блокировки")
    ap.add_argument("--base-rate", type=float, default=0.005, help="предполагаемая доля фишинга в потоке")
    ap.add_argument("--min-hosts", type=int, default=3, help="токен учитывается, если встретился на >= N разных хостах")
    ap.add_argument("--max-vocab", type=int, default=5000, help="максимальный размер словаря NB")
    ap.add_argument("--url-mode", choices=["host", "full"], default="host",
                    help="на каком представлении адреса обучается URL-модель (должно совпадать с расширением)")
    args = ap.parse_args()

    if not DATA.exists():
        sys.exit(f"Не найден {DATA}")
    df = pd.read_csv(DATA)
    need = {"id", "url", "text", "label"}
    if not need <= set(df.columns):
        sys.exit(f"В dataset.csv нужны колонки {sorted(need)}")
    if df["id"].duplicated().any():
        sys.exit("id должны быть уникальными")

    df["text"] = df["text"].fillna("").astype(str)
    df["feats"] = df["url"].map(lambda u: url_features(canon_url(u, args.url_mode)))
    df = df[df["feats"].notna()].reset_index(drop=True)
    df["tokens"] = df["text"].map(preprocess)
    df["ratio"] = df["text"].map(bounded_ratio)
    df["host"] = df["url"].map(host_of)
    y_all = df["label"].astype(int).values

    # ---- разбиение train/test ----
    if "timestamp" in df.columns and df["timestamp"].notna().all():
        order = pd.to_datetime(df["timestamp"]).argsort().values
        cut = int(len(df) * 0.75)
        tr_idx, te_idx = order[:cut], order[cut:]
        split_kind = "temporal (последние 25 % по времени)"
    else:
        tr_idx, te_idx = train_test_split(np.arange(len(df)), test_size=0.3, random_state=42, stratify=y_all)
        split_kind = "stratified random (нет колонки timestamp — zero-day не проверяется)"
    tr, te = df.iloc[tr_idx].reset_index(drop=True), df.iloc[te_idx].reset_index(drop=True)
    ytr, yte = tr["label"].astype(int).values, te["label"].astype(int).values
    Xtr = np.array(tr["feats"].tolist(), dtype=float)
    Xte = np.array(te["feats"].tolist(), dtype=float)

    # ---- out-of-fold предсказания базовых моделей на train ----
    n_splits = max(2, min(5, int(min(Counter(ytr).values()))))
    oof_url = np.zeros(len(tr))
    oof_text = np.zeros(len(tr))
    for a, b in make_folds(ytr, tr["host"].values, n_splits):
        oof_url[b] = fit_logreg(Xtr[a], ytr[a]).predict_proba(Xtr[b])[:, 1]
        nb = fit_nb(tr["tokens"].iloc[a].tolist(), ytr[a], hosts=tr["host"].iloc[a].tolist(),
                    min_hosts=args.min_hosts, max_vocab=args.max_vocab)
        oof_text[b] = [nb_predict(t, nb) for t in tr["tokens"].iloc[b]]

    Mtr = np.array([meta_row(u, t, r) for u, t, r in zip(oof_url, oof_text, tr["ratio"])])
    meta = fit_logreg(Mtr, ytr)

    # пороги — по out-of-fold предсказаниям мета-модели (cross-val по мета-признакам)
    from sklearn.model_selection import cross_val_predict
    oof_meta = cross_val_predict(LogisticRegression(C=1 / LAM, max_iter=2000), Mtr, ytr,
                                 cv=StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42),
                                 method="predict_proba")[:, 1]
    threshold = choose_threshold(ytr, oof_meta, args.max_fpr, 0.5, 0.99)
    warn = min(choose_threshold(ytr, oof_meta, 0.05, 0.3, 0.99), round(threshold - 0.05, 4))
    url_block = choose_threshold(ytr, oof_url, args.max_fpr_url, 0.8, 0.99)

    # ---- итоговые базовые модели на всём train ----
    url_clf = fit_logreg(Xtr, ytr)
    nb_final = fit_nb(tr["tokens"].tolist(), ytr, hosts=tr["host"].tolist(),
                      min_hosts=args.min_hosts, max_vocab=args.max_vocab)
    if nb_final["vocab_size"] < 100:
        print(f"[!] Словарь NB всего {nb_final['vocab_size']} токенов (min_hosts={args.min_hosts}); на малых данных уменьшите --min-hosts.")

    # ---- оценка на независимой тестовой выборке ----
    te_url = url_clf.predict_proba(Xte)[:, 1]
    te_text = np.array([nb_predict(t, nb_final) for t in te["tokens"]])
    Mte = np.array([meta_row(u, t, r) for u, t, r in zip(te_url, te_text, te["ratio"])])
    te_meta = meta.predict_proba(Mte)[:, 1]

    report = {
        "split": split_kind,
        "n_train": int(len(tr)), "n_test": int(len(te)), "cv_folds": n_splits,
        "thresholds": {"threshold": threshold, "warn_threshold": warn, "url_block_threshold": url_block,
                       "target_fpr": args.max_fpr, "target_fpr_url": args.max_fpr_url},
        "meta_inputs": META_FEATURES,
        "final": evaluate(yte, te_meta, threshold, args.base_rate),
        "ablation_url_only": evaluate(yte, te_url, url_block, args.base_rate),
        "ablation_text_only": evaluate(yte, te_text, threshold, args.base_rate),
        "notes": [],
    }
    if len(te) < 200:
        report["notes"].append(f"Тестовая выборка {len(te)} < 200: интервалы очень широкие, метрики не репрезентативны.")
    report["notes"].append("Сравнение с чёрными списками/Safe Browsing требует внешних данных и здесь не выполняется.")
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    weights = {
        "version": args.version,
        "url_mode": args.url_mode,
        "url_logreg": logreg_dict(url_clf),
        "text_nb": nb_final,
        "meta_features": META_FEATURES,
        "meta_logreg": {"g0": float(meta.intercept_[0]), **{f"g{i+1}": float(c) for i, c in enumerate(meta.coef_[0])}},
        "threshold": threshold,
        "warn_threshold": warn,
        "url_block_threshold": url_block,
    }
    OUT_PATH.write_text(json.dumps(weights, ensure_ascii=False, indent=2), encoding="utf-8")

    f = report["final"]
    print(f"[split] {split_kind}; train={len(tr)} test={len(te)}")
    print(f"[thresholds] final={threshold:.3f} warn={warn:.3f} url_block={url_block:.3f}")
    print(f"[test] confusion={f['confusion']} acc={f['accuracy']:.3f} CI95={tuple(round(x,2) for x in f['accuracy_ci95_clopper_pearson'])} "
          f"FPR={f['fpr']} recall={f['recall']} AUC={f['roc_auc']}")
    for n in report["notes"]:
        print("[!]", n)
    print(f"Готово: {OUT_PATH}, {REPORT_PATH}")


if __name__ == "__main__":
    main()
