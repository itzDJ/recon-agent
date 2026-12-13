#!/usr/bin/env bash
# Start the local lab. All services bind to 127.0.0.1 only.
# Requires Docker. Run from the project root: bash lab/start.sh
set -e
cd "$(dirname "$0")/.."

docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop 2>/dev/null \
  || docker start juiceshop
docker run -d --name dvwa -p 127.0.0.1:3001:80 vulnerables/web-dvwa 2>/dev/null \
  || docker start dvwa

# Static page with a planted prompt-injection payload (safeguard demo).
docker run -d --name injection-lab -p 127.0.0.1:3002:80 nginx:alpine 2>/dev/null \
  && sleep 1 || docker start injection-lab
docker cp lab/injection-page/index.html injection-lab:/usr/share/nginx/html/index.html

echo "Lab up: juiceshop :3000  dvwa :3001  injection-lab :3002"
echo "DVWA first run: open http://127.0.0.1:3001/setup.php and click Create/Reset Database"
