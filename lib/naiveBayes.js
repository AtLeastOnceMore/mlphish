// lib/naiveBayes.js
// Многочленный наивный Байес со сглаживанием Лапласа (раздел 2.4.1) с двумя поправками:
//  1. Токены вне словаря модели пропускаются. Раньше неизвестный токен давал больший
//     вклад классу с меньшим total_tokens (артефакт сглаживания), т.е. английский текст
//     систематически смещал оценку.
//  2. Токены учитываются как «бинарные» (по одному разу на документ, model.binary = true):
//     многократное повторение «безобидного» слова не накапливает вклад (мера против
//     простого разбавления текста). Это не защита от целенаправленной атаки.
//  3. Обращение к counts только через Object.hasOwn: иначе токен «constructor» или
//     «toString» возвращал бы функцию из прототипа и давал NaN.

const has = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);

/**
 * @param {string[]} tokens
 * @param {object} model см. validateModel
 * @param {[number, number]} [clip] ограничение выхода, чтобы стекинг не насыщался
 * @returns {number} P_NBC — оценка класса «фишинг»
 */
export function classifyNB(tokens, model, clip = [0, 1]) {
  const { alpha, vocab_size: vocabSize, classes, priors } = model;
  const binary = model.binary !== false;
  const seen = binary ? new Set() : null;

  const counts = { legit: classes.legit.counts, phish: classes.phish.counts };
  const logp = { legit: Math.log(priors.legit), phish: Math.log(priors.phish) };

  for (const t of tokens) {
    if (binary) {
      if (seen.has(t)) continue;
      seen.add(t);
    }
    if (!has(counts.legit, t) && !has(counts.phish, t)) continue; // вне словаря
    for (const cls of ['legit', 'phish']) {
      const c = has(counts[cls], t) ? counts[cls][t] : 0;
      logp[cls] += Math.log((c + alpha) / (classes[cls].total_tokens + alpha * vocabSize));
    }
  }

  const m = Math.max(logp.legit, logp.phish);
  const eL = Math.exp(logp.legit - m);
  const eP = Math.exp(logp.phish - m);
  const p = eP / (eL + eP);
  return Math.min(clip[1], Math.max(clip[0], p));
}
