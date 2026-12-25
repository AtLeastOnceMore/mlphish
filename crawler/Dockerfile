# Образ краулера. Сборка: docker build -t antiphish-crawler .
FROM python:3.12-slim
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN pip install --no-cache-dir playwright pandas && playwright install --with-deps chromium \
 && chmod -R a+rX /ms-playwright && useradd -m -u 10001 crawler
WORKDIR /app
COPY safety.py crawl.py merge_crawl.py ./
USER crawler
ENTRYPOINT ["python", "crawl.py"]
