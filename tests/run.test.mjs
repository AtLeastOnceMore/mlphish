// Запуск: node --test tests/
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { writeFileSync, readFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadAll, ROOT } from './helpers.mjs';
import { extractUrlFeatures, toFeatureVector, countSubdomains, canonicalizeUrl } from '../lib/urlFeatures.js';
import { preprocessText } from '../lib/textPreprocessing.js';
import { computeUrgencySecurityRatio, boundedRatio } from '../lib/textFeatures.js';
import { classifyNB } from '../lib/naiveBayes.js';
import { predictLogReg, clip01 } from '../lib/logisticRegression.js';
import { metaClassify } from '../lib/metaClassifier.js';
import { validateModel } from '../lib/validateModel.js';
import { verifyUpdate } from '../lib/updateManager.js';

if (!globalThis.crypto?.subtle) globalThis.crypto = webcrypto;
const { model, stop, cfg, parity } = loadAll();

function analyze(url, text) {
  const feats = extractUrlFeatures(canonicalizeUrl(url, model.url_mode));
  const yUrl = predictLogReg(toFeatureVector(feats), model.url_logreg);
  const yText = classifyNB(preprocessText(text, stop, cfg.max_tokens), model.text_nb, cfg.prob_clip);
  const { ratio } = computeUrgencySecurityRatio(text);
  const p = metaClassify({ yUrl: clip01(yUrl, cfg.prob_clip), yText, ratio }, model.meta_logreg);
  const urlBlocked = yUrl > model.url_block_threshold;
  const level = p > model.threshold ? 'danger' : p > model.warn_threshold ? 'warning' : 'safe';
  return { yUrl, yText, ratio, p, urlBlocked, level };
}

test('валидная встроенная модель', () => {
  const v = validateModel(model);
  assert.ok(v.ok, v.errors.join(';'));
});

test('паритет JS и Python: признаки URL', () => {
  for (const [u, vec] of Object.entries(parity.urls)) {
    const f = extractUrlFeatures(u);
    if (vec === null) { assert.equal(f.valid, false, u); continue; }
    assert.deepEqual(toFeatureVector(f), vec, u);
  }
});

test('паритет JS и Python: канонизация host-режима', () => {
  for (const [u, ref] of Object.entries(parity.canon_host)) assert.equal(canonicalizeUrl(u, 'host'), ref, u);
});

test('паритет JS и Python: токены и ratio', () => {
  for (const [t, ref] of Object.entries(parity.texts)) {
    assert.deepEqual(preprocessText(t, stop, cfg.max_tokens), ref.tokens, t);
    assert.ok(Math.abs(computeUrgencySecurityRatio(t).ratio - ref.ratio) < 1e-12, t);
  }
});

test('ratio ограничен и не насыщает мета-модель', () => {
  assert.equal(boundedRatio(0, 2), 2 / 3);
  for (const [x1, x2] of [[0, 0], [0, 50], [10, 0], [3, 3]]) {
    const r = boundedRatio(x1, x2);
    assert.ok(r >= 0 && r < 1);
  }
});

test('составные суффиксы и сокращатели', () => {
  assert.equal(countSubdomains('a.b.example.co.uk'), 2);
  assert.equal(countSubdomains('www.example.com'), 1);
  assert.equal(extractUrlFeatures('http://notbit.ly/x').usesShortener, 0);
  assert.equal(extractUrlFeatures('http://bit.ly/x').usesShortener, 1);
  assert.equal(extractUrlFeatures('http://www.bit.ly/x').usesShortener, 1);
});

test('NB: токены прототипа и вне словаря не дают NaN / смещения', () => {
  const p = classifyNB(['constructor', 'tostring', '__proto__', 'hasownproperty'], model.text_nb);
  assert.ok(Number.isFinite(p));
  assert.ok(Math.abs(p - model.text_nb.priors.phish) < 1e-9); // всё вне словаря → только априор
});

test('NB: повтор «безобидного» слова не накапливает вклад (бинарный режим)', () => {
  const w = Object.keys(model.text_nb.classes.legit.counts)[0];
  assert.equal(classifyNB([w], model.text_nb), classifyNB(Array(500).fill(w), model.text_nb));
});

// Сценарии с ОЖИДАЕМЫМ решением (столбец, которого не хватало в табл. 3.4).
// expect: 'blocked-url' (быстрый контур), либо уровень полного контура.
const SCENARIOS = [
  { name: 'google.com/signin + вход/пароль', url: 'https://www.google.com/signin', text: 'Вход. Введите логин и пароль', expect: 'not-danger' },
  { name: 'IP + secure-login + срочность', url: 'http://192.168.1.5/secure-login/verify-account?user=confirm', text: 'Срочно подтвердите пароль, аккаунт заблокирован', expect: 'blocked-url|danger' },
  { name: 'github.com обычный текст', url: 'https://github.com/', text: 'Расписание занятий опубликовано на сайте университета', expect: 'safe' },
  { name: 'вложенный домен + текст угрозы', url: 'http://appleid-verify-secure.com.locked-account.info/', text: 'Срочно подтвердите пароль и логин, аккаунт заблокирован', expect: 'blocked-url|danger|warning' },
];
for (const s of SCENARIOS) {
  test('сценарий: ' + s.name, () => {
    const r = analyze(s.url, s.text);
    const actual = r.urlBlocked ? 'blocked-url' : r.level;
    const ok = s.expect.split('|').some((e) => e === actual || (e === 'not-danger' && actual !== 'danger' && actual !== 'blocked-url'));
    assert.ok(ok, `ожидалось ${s.expect}, получено ${actual} (yUrl=${r.yUrl.toFixed(3)}, yText=${r.yText.toFixed(3)}, ratio=${r.ratio.toFixed(3)}, p=${r.p.toFixed(3)})`);
  });
}

// ---- обновления: подпись, откат, границы ----
async function signedPair(obj, mutateAfterSign) {
  const dir = mkdtempSync(join(tmpdir(), 'ap-'));
  const priv = join(dir, 'k.pem');
  const jwk = JSON.parse(execFileSync('python3', [join(ROOT, 'training/sign_model.py'), 'keygen', priv], { encoding: 'utf-8' }));
  const f = join(dir, 'w.json');
  writeFileSync(f, JSON.stringify(obj));
  execFileSync('python3', [join(ROOT, 'training/sign_model.py'), 'sign', priv, f]);
  const sig = Buffer.from(readFileSync(f + '.sig', 'utf-8'), 'base64');
  let bytes = readFileSync(f);
  if (mutateAfterSign) bytes = Buffer.from(mutateAfterSign(bytes.toString()));
  return { bytes, sig, jwk };
}

test('обновление: корректная подпись и новая версия принимаются', async () => {
  const { bytes, sig, jwk } = await signedPair({ ...model, version: model.version + 1 });
  const r = await verifyUpdate(bytes, sig, jwk, model.version);
  assert.ok(r.ok, r.reason);
});
test('обновление: подменённое содержимое отвергается', async () => {
  const { bytes, sig, jwk } = await signedPair({ ...model, version: model.version + 1 }, (s) => s.replace('"threshold"', '"threshold" '));
  assert.equal((await verifyUpdate(bytes, sig, jwk, model.version)).ok, false);
});
test('обновление: откат версии отвергается', async () => {
  const { bytes, sig, jwk } = await signedPair({ ...model, version: model.version });
  assert.equal((await verifyUpdate(bytes, sig, jwk, model.version)).ok, false);
});
test('обновление: порог 0.01 / нулевые границы отвергаются даже с верной подписью', async () => {
  const { bytes, sig, jwk } = await signedPair({ ...model, version: model.version + 1, threshold: 0.99, warn_threshold: 0.98, url_block_threshold: 0.01 });
  assert.equal((await verifyUpdate(bytes, sig, jwk, model.version)).ok, false);
});
test('обновление: без ключа отключено', async () => {
  const { bytes, sig } = await signedPair({ ...model, version: model.version + 1 });
  assert.equal((await verifyUpdate(bytes, sig, null, 0)).ok, false);
});
