// lib/urlFeatures.js
// Извлечение признаков u1..u11 (таблица 2.2, раздел 2.4.2).
//
// Исправлено по замечаниям рецензии:
//  - число поддоменов считается относительно регистрируемого домена с учётом
//    составных суффиксов (co.uk, com.br, ...) из config.json, а не «точек минус один»;
//    это компактное приближение Public Suffix List, а не сам PSL;
//  - сокращатели сравниваются по точной границе: host === s или host заканчивается на '.' + s
//    (раньше notbit.ly распознавался как bit.ly).

import { getConfig } from './config.js';

function isIPHostname(hostname) {
  if (!hostname) return false;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) return true;
  if (hostname.includes(':') && /^[0-9a-fA-F:]+$/.test(hostname)) return true; // IPv6 (без скобок)
  return false;
}

/** Нормализует hostname: нижний регистр, без завершающей точки, без скобок IPv6. */
function normalizeHost(h) {
  return (h || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
}

export function hostMatchesDomain(hostname, domain) {
  return hostname === domain || hostname.endsWith('.' + domain);
}

/** Число меток слева от регистрируемого домена. */
export function countSubdomains(hostname) {
  if (!hostname || isIPHostname(hostname)) return 0;
  const { multipartSet } = getConfig();
  const labels = hostname.split('.');
  if (labels.length < 2) return 0;
  const last2 = labels.slice(-2).join('.');
  const suffixLabels = multipartSet.has(last2) ? 2 : 1;
  return Math.max(labels.length - suffixLabels - 1, 0);
}

/**
 * Приведение адреса к виду, на котором обучена URL-модель (weights.url_mode):
 *  'host' — https://<хост без www>/ (путь, параметры и схема отбрасываются),
 *  'full' — адрес как есть.
 * Должно совпадать с canon_url() в training/train_models.py.
 */
export function canonicalizeUrl(rawUrl, mode) {
  if (mode !== 'host') return rawUrl;
  try {
    const h = normalizeHost(new URL(rawUrl).hostname).replace(/^www\./, '');
    if (!h) return rawUrl;
    return 'https://' + (h.includes(':') ? `[${h}]` : h) + '/';
  } catch {
    return rawUrl;
  }
}

export function extractUrlFeatures(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (e) {
    return {
      u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, u6: 0, u7: 0, u8: 0, u9: 0, u10: 0, u11: 0,
      usesShortener: 0, valid: false
    };
  }

  const { shortenerSet } = getConfig();
  const full = rawUrl;
  const hostname = normalizeHost(parsed.hostname);
  const segments = (parsed.pathname || '').split('/').filter(Boolean);
  const maxSegmentLen = segments.length ? Math.max(...segments.map((s) => s.length)) : 0;
  const countChar = (re) => (full.match(re) || []).length;
  const usesShortener = [...shortenerSet].some((s) => hostMatchesDomain(hostname, s));

  return {
    u1: full.length,
    u2: countChar(/\./g),
    u3: countChar(/-/g),
    u4: countChar(/_/g),
    u5: countChar(/%/g),
    u6: countChar(/[0-9]/g),
    u7: maxSegmentLen,
    u8: isIPHostname(hostname) ? 1 : 0,
    u9: full.includes('@') ? 1 : 0,
    u10: parsed.protocol === 'https:' ? 1 : 0,
    u11: countSubdomains(hostname),
    usesShortener: usesShortener ? 1 : 0, // вне вектора u1..u11
    valid: true
  };
}

export function toFeatureVector(feats) {
  return [feats.u1, feats.u2, feats.u3, feats.u4, feats.u5, feats.u6,
          feats.u7, feats.u8, feats.u9, feats.u10, feats.u11];
}
