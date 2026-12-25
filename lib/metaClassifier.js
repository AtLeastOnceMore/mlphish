// lib/metaClassifier.js
// Мета-классификатор второго уровня (stacking, раздел 2.4.3).
//
// Вход — только предсказания базовых моделей и ограниченный признак ratio:
//   m = [yUrl, yText, ratio]
// Признаки u8 и u10 из мета-модели УДАЛЕНЫ: они уже входят в URL-модель, и их повторная
// подача дублировала вход. Порядок и состав входов задаёт weights.meta_features, поэтому
// код инференса и обучения не расходятся.

import { sigmoid } from './logisticRegression.js';

export const META_FEATURES = ['yUrl', 'yText', 'ratio'];

/**
 * @param {{yUrl:number, yText:number, ratio:number}} m
 * @param {{g0:number, g1:number, g2:number, g3:number}} gamma
 */
export function metaClassify(m, gamma) {
  const z = gamma.g0 + gamma.g1 * m.yUrl + gamma.g2 * m.yText + gamma.g3 * m.ratio;
  return sigmoid(z);
}

export function metaContributions(m, gamma) {
  return {
    yUrl: +(gamma.g1 * m.yUrl).toFixed(3),
    yText: +(gamma.g2 * m.yText).toFixed(3),
    ratio: +(gamma.g3 * m.ratio).toFixed(3)
  };
}
