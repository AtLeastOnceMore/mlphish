// background.js — фоновый сервисный обработчик (service worker, раздел 2.6.1).
//
// ВАЖНО об ограничениях платформы (исправлено относительно прежней версии):
//  * webNavigation.onBeforeNavigate — уведомительное событие. Запрос к серверу уже уходит,
//    поэтому «блокировка по URL» = перенаправление вкладки на страницу расширения сразу
//    после начала навигации, а не отмена запроса. declarativeNetRequest здесь НЕ решение:
//    он применяет заранее заданные правила и не может вызвать ML-модель. Предотвратить
//    сам запрос по оценке модели в MV3 нельзя (блокирующий webRequest доступен только для
//    расширений, устанавливаемых политикой). Реальная цель системы — обнаружение и
//    предупреждение, а не гарантированное предотвращение.
//  * Анализ текста возможен только после загрузки страницы (document_idle).
//  * service worker MV3 завершается при простое, поэтому MODEL — не источник истины:
//    при каждом запуске модель загружается заново (modelReady).
//  * Предупреждение уровня «danger» показывается страницей расширения (blocked.html),
//    а не окном внутри страницы, которую контролирует злоумышленник.

import { setConfig, getConfig } from './lib/config.js';
import { extractUrlFeatures, toFeatureVector, canonicalizeUrl } from './lib/urlFeatures.js';
import { predictLogReg, clip01 } from './lib/logisticRegression.js';
import { preprocessText } from './lib/textPreprocessing.js';
import { classifyNB } from './lib/naiveBayes.js';
import { computeUrgencySecurityRatio } from './lib/textFeatures.js';
import { metaClassify, metaContributions } from './lib/metaClassifier.js';
import { validateModel } from './lib/validateModel.js';
import { scheduleUpdateChecks, registerUpdateAlarmListener, MODEL_OVERRIDE_KEY } from './lib/updateManager.js';

const HISTORY_KEY = 'antiphish_history';
const ALLOW_KEY = 'antiphish_allowed_hosts'; // chrome.storage.session: только до конца сессии браузера
const MAX_HISTORY = 100;
const MAX_ALLOWED = 50;
const MAX_TEXT_HARD = 20000;
const BLOCKED_PAGE = chrome.runtime.getURL('blocked.html');

let MODEL = null;
let STOPWORDS = new Set();

async function loadJson(path) {
  const r = await fetch(chrome.runtime.getURL(path));
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

async function loadModel() {
  const t0 = performance.now();
  const [cfg, bundled, ru, en] = await Promise.all([
    loadJson('model/config.json'),
    loadJson('model/weights.json'),
    loadJson('model/stopwords_ru.json'),
    loadJson('model/stopwords_en.json')
  ]);
  setConfig(cfg);
  STOPWORDS = new Set([...ru, ...en]);

  const vb = validateModel(bundled);
  if (!vb.ok) throw new Error('встроенная модель невалидна: ' + vb.errors.join('; '));

  // Модель из обновления используется только если прошла валидацию и не старее встроенной.
  const { [MODEL_OVERRIDE_KEY]: override } = await chrome.storage.local.get(MODEL_OVERRIDE_KEY);
  let source = 'дистрибутив';
  MODEL = bundled;
  if (override) {
    const vo = validateModel(override);
    if (vo.ok && override.version >= bundled.version) {
      MODEL = override;
      source = 'обновление';
    } else {
      await chrome.storage.local.remove(MODEL_OVERRIDE_KEY);
      console.warn('[AntiPhish-ML] сохранённое обновление отвергнуто:', vo.errors.join('; '));
    }
  }
  console.log(`[AntiPhish-ML] Модель v${MODEL.version} (${source}) загружена за ${(performance.now() - t0).toFixed(1)} мс`);
}

const modelReady = loadModel().catch((e) => {
  MODEL = null;
  console.error('[AntiPhish-ML] модель не загружена, анализ отключён:', e.message);
});

scheduleUpdateChecks();
registerUpdateAlarmListener();

// ---------- вспомогательное ----------

function isHttpUrl(u) {
  try { return /^https?:$/.test(new URL(u).protocol); } catch { return false; }
}
function hostOf(u) {
  try { return new URL(u).hostname.toLowerCase(); } catch { return ''; }
}

async function isAllowed(host) {
  const { [ALLOW_KEY]: list = [] } = await chrome.storage.session.get(ALLOW_KEY);
  return list.includes(host);
}
async function allowHost(host) {
  const { [ALLOW_KEY]: list = [] } = await chrome.storage.session.get(ALLOW_KEY);
  if (!list.includes(host)) list.unshift(host);
  list.length = Math.min(list.length, MAX_ALLOWED);
  await chrome.storage.session.set({ [ALLOW_KEY]: list });
}

// История хранит только хост (без пути, параметров и токенов) — минимизация персональных данных.
async function pushHistory(entry) {
  const { [HISTORY_KEY]: history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  history.unshift({ ...entry, id: crypto.randomUUID() });
  if (history.length > MAX_HISTORY) history.length = MAX_HISTORY;
  await chrome.storage.local.set({ [HISTORY_KEY]: history });
}

function classifyUrlOnly(url) {
  const feats = extractUrlFeatures(canonicalizeUrl(url, MODEL.url_mode));
  if (!feats.valid) return { yUrl: 0, feats };
  const yUrl = predictLogReg(toFeatureVector(feats), MODEL.url_logreg);
  return { yUrl, feats };
}

function setBadge(tabId, level) {
  const text = level === 'danger' ? '!' : level === 'warning' ? '?' : '';
  const color = level === 'danger' ? '#d93025' : level === 'warning' ? '#f9ab00' : '#188038';
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

function redirectToBlocked(tabId, reason, score, originalUrl) {
  const u = BLOCKED_PAGE + '?reason=' + reason + '&score=' + score.toFixed(2) +
    '&original=' + encodeURIComponent(originalUrl);
  return chrome.tabs.update(tabId, { url: u });
}

// ---------- быстрый контур: URL при навигации ----------

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !isHttpUrl(details.url)) return;
  await modelReady;
  if (!MODEL) return;

  const host = hostOf(details.url);
  if (await isAllowed(host)) return;

  const { yUrl } = classifyUrlOnly(details.url);
  if (yUrl > MODEL.url_block_threshold) {
    // Редирект ПОСЛЕ начала навигации (см. комментарий в начале файла).
    redirectToBlocked(details.tabId, 'url', yUrl, details.url);
    setBadge(details.tabId, 'danger');
    await pushHistory({ host, ts: Date.now(), verdict: 1, pFinal: yUrl, yUrl, source: 'url-only' });
  }
});

// ---------- полный контур: текст от content script ----------

async function handlePageContent(msg, sender) {
  await modelReady;
  if (!MODEL) return;
  const tabId = sender.tab?.id;
  const url = sender.url; // URL берём у браузера, а не из сообщения страницы
  if (tabId === undefined || !isHttpUrl(url)) return;
  const host = hostOf(url);
  if (await isAllowed(host)) return;

  const cfg = getConfig();
  const text = String(msg.text).slice(0, Math.min(MAX_TEXT_HARD, cfg.max_text_chars * 2));
  const t0 = performance.now();

  const { yUrl, feats } = classifyUrlOnly(url);
  const tokens = preprocessText(text, STOPWORDS, cfg.max_tokens);
  const yText = classifyNB(tokens, MODEL.text_nb, cfg.prob_clip);
  const { ratio } = computeUrgencySecurityRatio(text);
  const m = { yUrl: clip01(yUrl, cfg.prob_clip), yText, ratio };
  const pFinal = metaClassify(m, MODEL.meta_logreg);
  const inferMs = +(performance.now() - t0).toFixed(3);

  const level = pFinal > MODEL.threshold ? 'danger' : pFinal > MODEL.warn_threshold ? 'warning' : 'safe';
  const verdict = level === 'danger' ? 1 : 0;
  const contributions = metaContributions(m, MODEL.meta_logreg);

  await pushHistory({ host, ts: Date.now(), verdict, level, pFinal, yUrl, yText, contributions, inferMs, source: 'full' });
  setBadge(tabId, level);

  if (level === 'danger') {
    redirectToBlocked(tabId, 'text', pFinal, url);
  } else if (level === 'warning') {
    chrome.tabs.sendMessage(tabId, { type: 'SHOW_BANNER', level, pFinal }, { frameId: 0 }).catch(() => {});
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== 'string') return;

  if (msg.type === 'PAGE_CONTENT') {
    if (sender.frameId !== 0 || typeof msg.text !== 'string') return;
    handlePageContent(msg, sender).catch((e) => console.warn('[AntiPhish-ML]', e.message));
    return; // ответ не нужен
  }

  if (msg.type === 'ALLOW_HOST') {
    // Принимаем только от нашей страницы предупреждения и только корректный hostname.
    if (!sender.url || !sender.url.startsWith(BLOCKED_PAGE)) return;
    if (typeof msg.host !== 'string' || !/^[a-z0-9.\-:]{1,253}$/.test(msg.host)) return;
    allowHost(msg.host).then(() => sendResponse({ ok: true }));
    return true;
  }
});
