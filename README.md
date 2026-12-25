# AntiPhish-ML — прототип браузерного обнаружения фишинга (НИР, глава 3)

Расширение Chromium (Manifest V3): анализ URL (логистическая регрессия), текста страницы
(наивный Байес) и мета-классификатор (стекинг). Все вычисления выполняются в браузере.

## Запуск
1. `chrome://extensions` → «Режим разработчика» → «Загрузить распакованное» → папка `phishing-extension/`.
2. Тесты: `npm test` (Node ≥ 20, нужны `python3` + `cryptography` для теста подписи). Замеры: `npm run bench`.
3. Обучение: `cd training && pip install -r requirements.txt && python train_models.py`
   (пишет `model/weights.json` и `training/eval_report.json`), затем `python make_parity_fixtures.py`.
