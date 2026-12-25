// lib/updateManager.js
// Update Manager с проверкой подписи (раздел 2.5.4).
//
// Модель угроз канала обновления и принятые меры:
//  - Адрес и открытый ключ берутся ТОЛЬКО из пакета расширения (model/update_config.json),
//    не из chrome.storage и не из ответа сервера. Пока там null, обновления отключены.
//  - Подпись ECDSA P-256 / SHA-256 проверяется по точным байтам загруженного файла
//    (crypto.subtle.verify). Подпись лежит в <update_url>.sig (base64, формат r||s, 64 байта).
//    Одного SHA-256 без подписи недостаточно: атакующий, контролирующий сервер, подменит и файл, и хэш.
//  - Защита от отката: version должна быть строго больше установленной (хранится отдельно).
//  - Схема и границы значений проверяются validateModel() (пороги, веса, счётчики).
//  - Ограничение размера (MAX_BYTES), только https, credentials: 'omit', cache: 'no-store'.
//  - Откат на модель из дистрибутива при любой ошибке.
// Подписание: training/sign_model.py.

import { validateModel } from './validateModel.js';

const UPDATE_ALARM_NAME = 'antiphish-update-check';
const MODEL_OVERRIDE_KEY = 'antiphish_model_override';
const MAX_BYTES = 8 * 1024 * 1024;

// Будильник создаётся только если его ещё нет: service worker MV3 просыпается часто, и
// повторный create() каждый раз сбрасывал бы отсчёт периода (проверка так и не наступила бы).
export async function scheduleUpdateChecks(periodInMinutes = 60 * 24) {
  const existing = await chrome.alarms.get(UPDATE_ALARM_NAME);
  if (!existing) chrome.alarms.create(UPDATE_ALARM_NAME, { periodInMinutes });
}

function b64ToBytes(b64) {
  const bin = atob(String(b64).trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Чистая функция проверки: подпись, схема, границы, версия.
 * @returns {Promise<{ok:boolean, model?:object, reason?:string}>}
 */
export async function verifyUpdate(modelBytes, sigBytes, publicKeyJwk, currentVersion) {
  try {
    if (!publicKeyJwk) return { ok: false, reason: 'не задан открытый ключ' };
    if (modelBytes.byteLength > MAX_BYTES) return { ok: false, reason: 'файл слишком большой' };
    if (sigBytes.byteLength !== 64) return { ok: false, reason: 'неверный размер подписи' };

    const key = await crypto.subtle.importKey(
      'jwk', publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']
    );
    const valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, modelBytes);
    if (!valid) return { ok: false, reason: 'подпись не совпала' };

    const model = JSON.parse(new TextDecoder().decode(modelBytes));
    const v = validateModel(model);
    if (!v.ok) return { ok: false, reason: 'схема/границы: ' + v.errors.join('; ') };
    if (model.version <= currentVersion) return { ok: false, reason: `откат/повтор версии (${model.version} <= ${currentVersion})` };
    return { ok: true, model };
  } catch (e) {
    return { ok: false, reason: 'ошибка проверки: ' + e.message };
  }
}

async function readLimited(resp) {
  const len = Number(resp.headers.get('content-length') || 0);
  if (len > MAX_BYTES) throw new Error('слишком большой ответ');
  const buf = await resp.arrayBuffer();
  if (buf.byteLength > MAX_BYTES) throw new Error('слишком большой ответ');
  return new Uint8Array(buf);
}

export async function checkForUpdates() {
  try {
    const cfg = await (await fetch(chrome.runtime.getURL('model/update_config.json'))).json();
    if (!cfg.update_url || !cfg.public_key_jwk) return null; // обновления отключены
    if (!/^https:\/\//.test(cfg.update_url)) throw new Error('update_url должен быть https');

    const opts = { cache: 'no-store', credentials: 'omit', redirect: 'error' };
    const [mResp, sResp] = await Promise.all([fetch(cfg.update_url, opts), fetch(cfg.update_url + '.sig', opts)]);
    if (!mResp.ok || !sResp.ok) throw new Error(`HTTP ${mResp.status}/${sResp.status}`);
    const modelBytes = await readLimited(mResp);
    const sigBytes = b64ToBytes(new TextDecoder().decode(await readLimited(sResp)));

    const { [MODEL_OVERRIDE_KEY]: cur } = await chrome.storage.local.get(MODEL_OVERRIDE_KEY);
    const bundled = await (await fetch(chrome.runtime.getURL('model/weights.json'))).json();
    const currentVersion = Math.max(bundled.version ?? 0, cur?.version ?? 0);

    const res = await verifyUpdate(modelBytes, sigBytes, cfg.public_key_jwk, currentVersion);
    if (!res.ok) {
      console.warn('[AntiPhish-ML] Обновление отклонено:', res.reason);
      return null;
    }
    await chrome.storage.local.set({ [MODEL_OVERRIDE_KEY]: res.model });
    console.log('[AntiPhish-ML] Модель обновлена до версии', res.model.version);
    return res.model;
  } catch (e) {
    console.warn('[AntiPhish-ML] Не удалось проверить обновления:', e.message);
    return null;
  }
}

export function registerUpdateAlarmListener() {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === UPDATE_ALARM_NAME) checkForUpdates();
  });
}

export { MODEL_OVERRIDE_KEY };
