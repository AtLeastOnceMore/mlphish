import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { setConfig } from '../lib/config.js';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const rd = (p) => JSON.parse(readFileSync(join(ROOT, p), 'utf-8'));

export function loadAll() {
  setConfig(rd('model/config.json'));
  return {
    model: rd('model/weights.json'),
    stop: new Set([...rd('model/stopwords_ru.json'), ...rd('model/stopwords_en.json')]),
    cfg: rd('model/config.json'),
    parity: rd('tests/parity.json')
  };
}
