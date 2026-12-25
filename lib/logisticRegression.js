// lib/logisticRegression.js
// Логистическая регрессия (раздел 2.4.2).

export function sigmoid(z) {
  return 1 / (1 + Math.exp(-z));
}

/**
 * @param {number[]} featureVector вектор [u1..up] в порядке обучения
 * @param {{beta0:number, beta:number[]}} weights
 */
export function predictLogReg(featureVector, weights) {
  let z = weights.beta0;
  for (let i = 0; i < featureVector.length; i++) {
    z += (weights.beta[i] ?? 0) * featureVector[i];
  }
  return sigmoid(z);
}

export function clip01(p, [lo, hi]) {
  return Math.min(hi, Math.max(lo, p));
}
