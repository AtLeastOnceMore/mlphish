// blocked.js — страница предупреждения (страница расширения, недоступная скриптам сайта).
// Безопасность: параметры из query-строки считаются недоверенными. Схема original
// проверяется (только http/https), вывод — только через textContent, URLSearchParams уже
// декодирует значения (повторный decodeURIComponent убран).

const params = new URLSearchParams(location.search);

function safeOriginal(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  } catch {
    return null;
  }
}

const original = safeOriginal(params.get('original'));
const scoreNum = Math.min(1, Math.max(0, parseFloat(params.get('score'))));
const reason = params.get('reason') === 'text' ? 'text' : 'url';

document.getElementById('score').textContent = Number.isFinite(scoreNum) ? `${Math.round(scoreNum * 100)}%` : 'н/д';
document.getElementById('reason').textContent =
  reason === 'text' ? 'по содержимому страницы (поле ввода пароля/карты + подозрительный текст)' : 'по структуре адреса';
// Показываем только хост: путь и параметры могут содержать токены.
document.getElementById('original').textContent = original ? original.hostname : '(адрес недоступен)';

const proceed = document.getElementById('proceed');
if (!original) proceed.disabled = true;

document.getElementById('back').onclick = () => {
  if (history.length > 1) history.back();
  else window.close();
};

proceed.onclick = async () => {
  if (!original) return;
  // Исключение действует только для этого хоста и только до конца сессии браузера.
  await chrome.runtime.sendMessage({ type: 'ALLOW_HOST', host: original.hostname.toLowerCase() });
  location.replace(original.href);
};
