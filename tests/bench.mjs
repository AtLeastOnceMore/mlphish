// Замер вычислительной части (Node, не браузер). Отличия от прежней методики:
// холодный и прогретый режимы, реалистичный текст ~5000 символов, медиана и p95.
// Сквозную задержку (onBeforeNavigate → редирект; load → предупреждение) и холодный старт
// service worker нужно мерить в Chrome: inferMs пишется в историю расширения, время загрузки
// модели — в консоль service worker.
import { performance } from 'node:perf_hooks';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { loadAll, ROOT } from './helpers.mjs';
import { extractUrlFeatures, toFeatureVector } from '../lib/urlFeatures.js';
import { predictLogReg, clip01 } from '../lib/logisticRegression.js';
import { preprocessText } from '../lib/textPreprocessing.js';
import { classifyNB } from '../lib/naiveBayes.js';
import { computeUrgencySecurityRatio } from '../lib/textFeatures.js';
import { metaClassify } from '../lib/metaClassifier.js';

const { model, stop, cfg } = loadAll();
const base = 'Вход в личный кабинет. Введите логин и пароль, подтвердите аккаунт. Каталог товаров и новости компании. ';
const long = base.repeat(Math.ceil(5000 / base.length)).slice(0, 5000);
const shortT = 'Срочно подтвердите пароль';
const url = 'https://accounts.example.co.uk/signin?x=1';

function full(text) {
  const f = extractUrlFeatures(url);
  const yu = predictLogReg(toFeatureVector(f), model.url_logreg);
  const yt = classifyNB(preprocessText(text, stop, cfg.max_tokens), model.text_nb, cfg.prob_clip);
  const { ratio } = computeUrgencySecurityRatio(text);
  return metaClassify({ yUrl: clip01(yu, cfg.prob_clip), yText: yt, ratio }, model.meta_logreg);
}
function run(name, fn, n = 5000) {
  const t = [];
  const t0 = performance.now(); fn(); const cold = performance.now() - t0;
  for (let i = 0; i < 500; i++) fn(); // прогрев JIT
  for (let i = 0; i < n; i++) { const s = performance.now(); fn(); t.push(performance.now() - s); }
  t.sort((a, b) => a - b);
  const q = (p) => t[Math.min(t.length - 1, Math.floor(p * t.length))];
  console.log(`${name.padEnd(28)} 1-й вызов ${cold.toFixed(3)} мс | медиана ${q(0.5).toFixed(4)} | p95 ${q(0.95).toFixed(4)} | p99 ${q(0.99).toFixed(4)} мс`);
}
console.log(`Node ${process.version}; weights.json = ${statSync(join(ROOT, 'model/weights.json')).size} байт`);
run('URL + LR', () => predictLogReg(toFeatureVector(extractUrlFeatures(url)), model.url_logreg));
run('полный конвейер, короткий', () => full(shortT));
run('полный конвейер, 5000 симв.', () => full(long));
console.log('heapUsed, МБ:', (process.memoryUsage().heapUsed / 1048576).toFixed(1));
