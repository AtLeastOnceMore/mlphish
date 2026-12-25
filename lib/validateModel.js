// lib/validateModel.js
// Проверка схемы и допустимых границ модели. Применяется и к модели из дистрибутива,
// и к модели из обновления: подменённый файл (порог 1.0, нулевые/гигантские веса,
// нечисловые значения) отвергается до использования.

const MAX_ABS_WEIGHT = 1e3;
const MAX_VOCAB = 200000;

const isNum = (x) => typeof x === 'number' && Number.isFinite(x);
const inUnit = (x) => isNum(x) && x > 0 && x < 1;

export function validateModel(m) {
  const errors = [];
  const err = (s) => errors.push(s);

  if (!m || typeof m !== 'object') return { ok: false, errors: ['модель не объект'] };

  if (!Number.isInteger(m.version) || m.version < 1) err('version: целое >= 1');

  if (m.url_mode !== undefined && m.url_mode !== 'host' && m.url_mode !== 'full') err('url_mode');

  // URL-модель
  const u = m.url_logreg;
  if (!u || !isNum(u.beta0) || Math.abs(u.beta0) > MAX_ABS_WEIGHT) err('url_logreg.beta0');
  if (!u || !Array.isArray(u.beta) || u.beta.length !== 11 ||
      !u.beta.every((b) => isNum(b) && Math.abs(b) <= MAX_ABS_WEIGHT)) err('url_logreg.beta: 11 чисел');

  // NB
  const nb = m.text_nb;
  if (!nb || !isNum(nb.alpha) || nb.alpha <= 0 || nb.alpha > 10) err('text_nb.alpha');
  if (!nb || !Number.isInteger(nb.vocab_size) || nb.vocab_size < 1 || nb.vocab_size > MAX_VOCAB) err('text_nb.vocab_size');
  if (!nb || !nb.priors || !inUnit(nb.priors.legit) || !inUnit(nb.priors.phish) ||
      Math.abs(nb.priors.legit + nb.priors.phish - 1) > 1e-6) err('text_nb.priors');
  for (const cls of ['legit', 'phish']) {
    const c = nb && nb.classes && nb.classes[cls];
    if (!c || !Number.isInteger(c.total_tokens) || c.total_tokens < 0 || !c.counts || typeof c.counts !== 'object') {
      err(`text_nb.classes.${cls}`);
      continue;
    }
    const vals = Object.values(c.counts);
    if (vals.length > MAX_VOCAB || !vals.every((v) => Number.isInteger(v) && v >= 0)) err(`text_nb.classes.${cls}.counts`);
  }

  // мета-модель
  const g = m.meta_logreg;
  if (!Array.isArray(m.meta_features) || m.meta_features.join(',') !== 'yUrl,yText,ratio') err('meta_features');
  for (const k of ['g0', 'g1', 'g2', 'g3']) {
    if (!g || !isNum(g[k]) || Math.abs(g[k]) > MAX_ABS_WEIGHT) err(`meta_logreg.${k}`);
  }

  // пороги: 0 < warn < threshold < 1 ; url_block_threshold в (0,1)
  if (!inUnit(m.threshold)) err('threshold');
  if (!inUnit(m.warn_threshold) || (inUnit(m.threshold) && m.warn_threshold >= m.threshold)) err('warn_threshold');
  if (!inUnit(m.url_block_threshold)) err('url_block_threshold');
  // нижняя граница порогов: порог < 0.5 при редкой базовой частоте превращает защиту в шум
  if (isNum(m.threshold) && m.threshold < 0.5) err('threshold < 0.5 запрещён');
  if (isNum(m.url_block_threshold) && m.url_block_threshold < 0.8) err('url_block_threshold < 0.8 запрещён');

  return { ok: errors.length === 0, errors };
}
