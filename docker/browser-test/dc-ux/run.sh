#!/bin/sh
# Screenshots of the Domain Connect UX flows (apply of two SPFM templates,
# free template editor). See "Browser checks" in Agents.MD.
#
#   sh docker/browser-test/dc-ux/run.sh [output-dir]
#
# Uses the python-tests image of docker-compose-test.yml as the app (with the
# browser-test startup scripts mounted), the browser-test compose stack, and
# the official Playwright image on the compose network.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
docker_dir=$(cd "$here/../.." && pwd)
work="${TMPDIR:-/tmp}/dc-ux"
out="${1:-$work/shots}"
project=dcux
playwright_image=mcr.microsoft.com/playwright:v1.61.0-noble

mkdir -p "$work/templates" "$work/node" "$out"
chmod 777 "$work/node"
chmod 777 "$out"
cp "$here"/templates/*.json "$work/templates/"
if [ ! -f "$work/templates/template.schema" ]; then
    # The editor needs template.schema from the Domain-Connect/Templates repo
    rm -rf "$work/tpl"
    git clone -q --depth 1 --filter=blob:none --sparse \
        https://github.com/Domain-Connect/Templates.git "$work/tpl"
    git -C "$work/tpl" sparse-checkout set --no-cone /template.schema
    cp "$work/tpl/template.schema" "$work/templates/"
fi

cat > "$work/override.yml" <<YAML
services:
  powerdns-admin:
    image: powerdns-admin-python-tests
    # the mounted scripts are not executable in a checkout
    entrypoint: ["/opt/wait-for-pdns.sh", "sh", "/opt/scenario/run-test-environment.sh"]
    volumes:
      - $work/templates:/app/DomainConnectTemplates:ro
      - $docker_dir/browser-test:/opt/scenario:ro
    environment:
      DC_TRACK_TEMPLATES: "True"
  mysql:
    # small: the dev container has little memory (data is on a tmpfs)
    command: ["--performance-schema=OFF", "--innodb-buffer-pool-size=16M",
              "--innodb-log-buffer-size=1M", "--key-buffer-size=1M"]
YAML

compose() {
    docker compose -p "$project" -f "$docker_dir/docker-compose-browser-test.yml" \
        -f "$work/override.yml" "$@"
}
trap 'compose down -v >/dev/null 2>&1 || true' EXIT

docker compose -f "$docker_dir/docker-compose-test.yml" build -q python-tests
compose up -d --no-build --wait powerdns-admin

# /opt/venv/bin/python is a symlink some container runtimes refuse to exec
compose exec -T -w /app -e PYTHONPATH=/app:/opt/venv/lib/python3.13/site-packages \
    powerdns-admin /usr/bin/python3.13 - < "$here/seed_zone.py"

# playwright is installed once into $work/node and kept for later runs
docker run --rm --network "${project}_browser-test" --ipc host \
    -v "$here":/uxscript:ro -v "$out":/shots -v "$work/node":/work \
    -e PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 -w /work "$playwright_image" \
    sh -c '{ [ -d node_modules/playwright ] || { npm init -y >/dev/null && npm install --silent --no-audit --no-fund playwright@1.61.0; }; } \
           && cp /uxscript/ux.js . && node ux.js'

echo "Screenshots in $out"
