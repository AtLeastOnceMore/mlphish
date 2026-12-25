#!/usr/bin/env bash
# Запуск краулера в ограниченном контейнере. НЕ ПРОВЕРЕНО в этой среде (нет Docker) — проверьте на своей машине.
# Использование: ./run_isolated.sh <папка_с_входными_и_выходными_файлами> [аргументы crawl.py...]
#   пример:      ./run_isolated.sh /srv/crawl --input /data/urls_dataset.csv --out /data/crawl.jsonl --probe-login
set -euo pipefail
DATA_DIR="$1"; shift

# 1) Отдельная сеть. На ХОСТЕ нужно один раз запретить ей выход в частные диапазоны (Linux):
#    SUBNET=$(docker network inspect crawl-net -f '{{(index .IPAM.Config 0).Subnet}}')
#    for NET in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8; do
#      sudo iptables -I DOCKER-USER -s "$SUBNET" -d "$NET" -j DROP
#    done
#    (правила для вашего же адресного плана/VPN добавьте сами; IPv6 фильтруется отдельно через ip6tables)
docker network inspect crawl-net >/dev/null 2>&1 || docker network create crawl-net

# 2) --no-sandbox нужен, потому что стандартный seccomp Docker не даёт Chromium создать собственную песочницу.
#    Это значит, что единственный барьер — контейнер. Для фишинга надёжнее запускать ВЕСЬ контейнер
#    внутри одноразовой виртуальной машины, которую удаляют после сбора.
docker run --rm --network crawl-net --dns 1.1.1.1 \
  --read-only --tmpfs /tmp:rw,size=512m --tmpfs /home/crawler:rw,size=512m \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 3g --cpus 2 \
  -v "$DATA_DIR":/data \
  antiphish-crawler --no-sandbox "$@"
