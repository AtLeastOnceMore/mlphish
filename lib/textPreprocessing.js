// lib/textPreprocessing.js
// Токенизация + упрощённая нормализация (раздел 2.4.1).
//
// lightStem() — эвристическое усечение окончаний, НЕ лемматизация. Чередования основы
// (подтвердить / подтверждение: д ~ жд) оно не объединяет; такие формы остаются разными
// токенами. Для английского текста стемминг не применяется (только нижний регистр).
// Список суффиксов берётся из model/config.json и общий с Python.

import { getConfig } from './config.js';

const CYRILLIC = /[а-яё]/;

export function lightStem(word) {
  const w = word.toLowerCase();
  if (w.length <= 3 || !CYRILLIC.test(w)) return w;
  for (const suf of getConfig().suffixesSorted) {
    if (w.endsWith(suf) && w.length - suf.length >= 3) return w.slice(0, w.length - suf.length);
  }
  return w;
}

export function tokenize(text) {
  return String(text).toLowerCase().match(/[а-яёa-z]+/g) || [];
}

/**
 * @param {string} text
 * @param {Set<string>} stopwordsSet
 * @param {number} [maxTokens] верхняя граница числа токенов (защита от раздувания текста)
 */
export function preprocessText(text, stopwordsSet, maxTokens = Infinity) {
  const out = [];
  for (const raw of tokenize(text)) {
    if (raw.length <= 1) continue;
    const t = lightStem(raw);
    if (t.length > 1 && !stopwordsSet.has(t)) {
      out.push(t);
      if (out.length >= maxTokens) break;
    }
  }
  return out;
}
