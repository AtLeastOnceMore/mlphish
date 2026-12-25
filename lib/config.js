// lib/config.js
// Единый источник лексиконов, суффиксов стеммера, списка сокращателей и
// составных суффиксов (model/config.json). Тот же файл читает training/train_models.py,
// поэтому JS- и Python-реализации не могут разойтись по спискам.

let CFG = null;

export function setConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') throw new Error('config: ожидается объект');
  for (const k of ['urgency_words', 'security_words', 'suffixes', 'shorteners', 'multipart_suffixes']) {
    if (!Array.isArray(cfg[k])) throw new Error(`config: поле ${k} должно быть массивом`);
  }
  CFG = {
    ...cfg,
    suffixesSorted: [...cfg.suffixes].sort((a, b) => b.length - a.length),
    shortenerSet: new Set(cfg.shorteners),
    multipartSet: new Set(cfg.multipart_suffixes)
  };
}

export function getConfig() {
  if (!CFG) throw new Error('config не инициализирован: вызовите setConfig() до использования lib/*');
  return CFG;
}
