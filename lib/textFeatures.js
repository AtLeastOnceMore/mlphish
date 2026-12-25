// lib/textFeatures.js
// Лексические признаки x1 (срочность) и x2 (учётные данные/безопасность), раздел 2.4.1.
//
// ИСПРАВЛЕНО: прежний ratio = x2/(x1 + 1e-6) при x1 = 0 давал порядка 10^6 и насыщал
// сигмоиду мета-модели (любая легитимная страница входа получала P_final = 1.0).
// Теперь ratio = x2 / (x1 + x2 + 1) ∈ [0, 1): монотонен по x2, убывает по x1,
// ограничен и не насыщает мета-модель. Формула обязана совпадать с training/train_models.py.

import { getConfig } from './config.js';

/** Подсчёт неперекрывающихся вхождений фраз (без учёта регистра). */
export function countPhraseOccurrences(text, phrases) {
  const lower = String(text).toLowerCase();
  let total = 0;
  for (const p of phrases) {
    const needle = p.toLowerCase();
    if (!needle) continue;
    let from = 0;
    for (;;) {
      const i = lower.indexOf(needle, from);
      if (i === -1) break;
      total++;
      from = i + needle.length;
    }
  }
  return total;
}

export function boundedRatio(x1, x2) {
  return x2 / (x1 + x2 + 1);
}

/** @returns {{x1:number, x2:number, ratio:number}} */
export function computeUrgencySecurityRatio(text) {
  const cfg = getConfig();
  const x1 = countPhraseOccurrences(text, cfg.urgency_words);
  const x2 = countPhraseOccurrences(text, cfg.security_words);
  return { x1, x2, ratio: boundedRatio(x1, x2) };
}
