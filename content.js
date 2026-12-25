// content.js — внедряемый сценарий (content script, раздел 2.6.1, этапы 4-5).
//
// Приватность: текст страницы отправляется на анализ ТОЛЬКО если на странице есть
// чувствительное поле (пароль, номер карты, одноразовый код). Страницы без таких полей
// (почта, новости и т.п.) проверяются лишь по URL в фоновом обработчике. Данные
// остаются в расширении (никуда не отправляются), объём ограничен MAX_TEXT_CHARS.
//
// Предупреждение уровня «warning» рисуется в закрытом shadow DOM со случайным именем:
// скрипты страницы не получают доступ к его содержимому через DOM API и не могут
// закрыть его Escape/кликом снаружи. Это защита «в глубину», а не гарантия: страница,
// которую контролирует злоумышленник, всё же может скрыть элемент CSS-правилами или
// удалить его. Поэтому уровень «danger» показывается страницей расширения (blocked.html).

const MAX_TEXT_CHARS = 5000;
const OBSERVE_MS = 15000;

const SENSITIVE_SELECTOR = [
  'input[type="password"]',
  'input[autocomplete="cc-number"]',
  'input[autocomplete="one-time-code"]',
  'input[autocomplete="current-password"]',
  'input[autocomplete="new-password"]'
].join(',');

function hasSensitiveField() {
  return !!document.querySelector(SENSITIVE_SELECTOR);
}

function extractPageText() {
  const pick = (sel, fn) => Array.from(document.querySelectorAll(sel)).map(fn).join(' ');
  const title = document.title || '';
  const metaTags = pick('meta[name="description"], meta[name="keywords"]', (m) => m.getAttribute('content') || '');
  const buttons = pick('button, input[type="submit"], input[type="button"]', (b) => b.innerText || b.value || '');
  const labels = pick('label', (l) => l.innerText || '');
  const placeholders = pick('input[type="password"]', (i) => i.placeholder || '');
  const bodyText = document.body ? document.body.innerText.slice(0, MAX_TEXT_CHARS) : '';
  return [title, metaTags, buttons, labels, placeholders, bodyText].join(' ');
}

let sent = false;
function sendForClassification() {
  if (sent) return;
  sent = true;
  chrome.runtime.sendMessage({ type: 'PAGE_CONTENT', text: extractPageText() }, () => {
    void chrome.runtime.lastError; // service worker мог быть недоступен — не критично
  });
}

function maybeSend() {
  if (!sent && hasSensitiveField()) sendForClassification();
}

// Страницы с формой, появляющейся позже (SPA): следим ограниченное время.
maybeSend();
if (!sent) {
  const mo = new MutationObserver(() => {
    maybeSend();
    if (sent) mo.disconnect();
  });
  mo.observe(document.documentElement, { childList: true, subtree: true });
  setTimeout(() => mo.disconnect(), OBSERVE_MS);
}

// ---------- предупреждение (warning) ----------

let bannerHost = null;
let reattachBudget = 5;

function showBanner(level, score) {
  if (bannerHost) return;
  const pct = Math.round(Math.min(1, Math.max(0, Number(score) || 0)) * 100);

  bannerHost = document.createElement('div');
  const root = bannerHost.attachShadow({ mode: 'closed' });

  const style = document.createElement('style');
  style.textContent = `
    :host { all: initial; }
    .bar { position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647; box-sizing: border-box;
      padding: 10px 16px; font: 14px system-ui, sans-serif; display: flex; gap: 12px;
      justify-content: space-between; align-items: center;
      background: #fff8e1; color: #7a5c00; border-bottom: 2px solid #f9ab00; }
    button { all: unset; cursor: pointer; font-weight: bold; padding: 2px 8px; }
  `;
  const bar = document.createElement('div');
  bar.className = 'bar';
  const label = document.createElement('span');
  label.textContent = `⚠ Страница может быть фишинговой (оценка модели: ${pct}%). Не вводите пароли и данные карт.`;
  const close = document.createElement('button');
  close.textContent = 'Закрыть';
  close.addEventListener('click', () => {
    reattachBudget = 0;
    bannerHost.remove();
  });
  bar.append(label, close);
  root.append(style, bar);
  document.documentElement.prepend(bannerHost);

  // Если страница удалила элемент — возвращаем его (ограниченное число раз).
  const mo = new MutationObserver(() => {
    if (!bannerHost.isConnected && reattachBudget > 0) {
      reattachBudget--;
      document.documentElement.prepend(bannerHost);
    }
    if (reattachBudget === 0 && !bannerHost.isConnected) mo.disconnect();
  });
  mo.observe(document.documentElement, { childList: true });
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id) return;
  if (msg && msg.type === 'SHOW_BANNER') showBanner(msg.level, msg.pFinal);
});
