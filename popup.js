// popup.js — раздел 2.2.2 ("Ведение журнала событий и обратная связь")

const HISTORY_KEY = 'antiphish_history';

function fmtPct(p) {
  return typeof p === 'number' ? `${(p * 100).toFixed(0)}%` : '—';
}

async function render() {
  const { [HISTORY_KEY]: history = [] } = await chrome.storage.local.get(HISTORY_KEY);
  const list = document.getElementById('history');
  list.innerHTML = '';

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let tabHost = '';
  try { tabHost = new URL(tab?.url).hostname.toLowerCase(); } catch { /* вкладка без доступного URL */ }
  const current = tabHost ? history.find((h) => h.host === tabHost) : undefined;

  const statusEl = document.getElementById('status');
  if (!current) {
    statusEl.textContent = 'Нет данных для текущей вкладки (текст анализируется только на страницах с полем пароля/карты)';
  } else if (current.verdict) {
    statusEl.textContent = `⚠ Опасно (${fmtPct(current.pFinal)})`;
    statusEl.style.background = '#fdecea';
  } else {
    statusEl.textContent = `✅ Похоже, безопасно (${fmtPct(current.pFinal)})`;
    statusEl.style.background = '#e6f4ea';
  }

  history.slice(0, 30).forEach((h) => {
    const li = document.createElement('li');

    const urlDiv = document.createElement('div');
    urlDiv.className = 'url';
    urlDiv.textContent = h.host;

    const metaDiv = document.createElement('div');
    metaDiv.className = 'meta';

    const label = document.createElement('span');
    label.textContent = `${h.verdict ? '⚠️' : '✅'} p=${fmtPct(h.pFinal)}`;

    metaDiv.appendChild(label);

    if (h.verdict) {
      const btn = document.createElement('button');
      btn.className = 'fp';
      if (h.falsePositiveReported) {
        btn.textContent = 'Отмечено ✔';
        btn.disabled = true;
      } else {
        btn.textContent = 'Ложное срабатывание?';
        btn.onclick = async () => {
          const { [HISTORY_KEY]: freshHistory = [] } = await chrome.storage.local.get(HISTORY_KEY);
          const idx = freshHistory.findIndex((e) => e.id === h.id);
          if (idx !== -1) {
            freshHistory[idx].falsePositiveReported = true;
            await chrome.storage.local.set({ [HISTORY_KEY]: freshHistory });
          }
          btn.textContent = 'Отмечено ✔'; // только локальная пометка, данные никуда не отправляются
          btn.disabled = true;
        };
      }
      metaDiv.appendChild(btn);
    }

    li.append(urlDiv, metaDiv);
    list.appendChild(li);
  });
}

render();
