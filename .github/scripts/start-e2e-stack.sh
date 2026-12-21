#!/usr/bin/env bash
set -euo pipefail

export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-kyui}
compose_files=(-f docker-compose.yml)
if [[ ${KYUI_UI_MATRIX:-0} == 1 ]]; then
  compose_files+=(-f e2e/fixtures/compose.ui.yml)
fi

compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "${compose_files[@]}" "$@"
  else
    # Amazon Linux Spot hosts ship Docker without the Compose plugin.
    docker run --rm --entrypoint docker -e COMPOSE_PROJECT_NAME \
      -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD:ro" -w "$PWD" \
      docker:28.5.2-cli@sha256:cd58b396e427d1ee8cddcc3f3b7e8d8c2ba45755c5dd5b821b6e615e1ccf4586 \
      compose "${compose_files[@]}" "$@"
  fi
}

if [[ $# -gt 0 ]]; then
  if [[ -f .env ]]; then
    compose "$@"
  fi
  exit
fi

docker pull "$KYORUX_IMAGE"
out=$(docker run --rm --entrypoint kong "$KYORUX_IMAGE" kyorux admin-token --name console --role rw)
token=$(echo "$out" | sed -n 3p | tr -d ' ')
line=$(echo "$out" | grep -o 'console:rw:[0-9a-f]*')
password=e2e-$(openssl rand -hex 12)
reader_token=
if [[ ${KYUI_UI_MATRIX:-0} == 1 ]]; then
  out=$(docker run --rm --entrypoint kong "$KYORUX_IMAGE" kyorux admin-token --name reader --role ro)
  reader_token=$(echo "$out" | sed -n 3p | tr -d ' ')
  reader_line=$(echo "$out" | grep -o 'reader:ro:[0-9a-f]*')
  test -n "$reader_token"
  echo "::add-mask::$reader_token"
fi
test -n "$token"
echo "::add-mask::$token"
echo "::add-mask::$password"
umask 077

ready() {
  compose exec -T kyorux kong health >/dev/null 2>&1 || return
  [[ ${KYUI_UI_MATRIX:-0} != 1 ]] || compose exec -T kyorux-dbless kong health >/dev/null 2>&1
}
{
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)"
  echo "KYUI_BOOTSTRAP_ADMIN_EMAIL=admin@example.com"
  echo "KYUI_BOOTSTRAP_ADMIN_PASSWORD=$password"
  echo "KYUI_MASTER_KEY=$(openssl rand -base64 32)"
  echo "KYORUX_CONSOLE_TOKEN=$token"
  echo "KYORUX_CONSOLE_TOKEN_LINE=$line"
  gateway_origins=http://kyorux:8001
  if [[ -n "$reader_token" ]]; then
    echo "KYORUX_READER_TOKEN=$reader_token"
    echo "KYORUX_READER_TOKEN_LINE=$reader_line"
    gateway_origins+=,http://kyorux-dbless:8001
  fi
  echo "KYUI_ALLOWED_GATEWAY_ORIGINS=$gateway_origins"
  echo "KYORUX_IMAGE=$KYORUX_IMAGE"
  echo "KYUI_IMAGE=$LOCAL_TAG"
} > .env
compose up -d
for i in $(seq 1 60); do
  curl -fsS localhost:8080/healthz >/dev/null 2>&1 && ready && break
  sleep 2
done
curl -fsS localhost:8080/healthz
ready
