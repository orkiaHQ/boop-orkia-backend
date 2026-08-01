#!/usr/bin/env zsh
set -euo pipefail

backend_root=${0:A:h:h}
frontend_root=${backend_root:h:h}/prototypes/riftr-linear-github
github_env=${ORKIA_GITHUB_ENV:-/Users/killix/.config/riftr/github-apps/riftr-local-dev-killix/riftr.env}
token_key_file=${ORKIA_TOKEN_KEY_FILE:-${backend_root}/.orkia-dev-token-key}

if [[ ! -r ${github_env} ]]; then
  print -u2 "GitHub App environment is not readable: ${github_env}"
  exit 1
fi

set -a
source ${github_env}
set +a

if [[ ! -r ${RIFTR__GITHUB__PRIVATE_KEY_PATH} ]]; then
  print -u2 "GitHub App private key is not readable"
  exit 1
fi

if [[ ! -f ${token_key_file} ]]; then
  old_umask=$(umask)
  umask 077
  openssl rand -base64 32 > ${token_key_file}
  umask ${old_umask}
fi

export ORKIA_DATABASE_URL=${ORKIA_DATABASE_URL:-postgres://orkia:orkia@127.0.0.1:5438/orkia}
export ORKIA_NATS_URL=${ORKIA_NATS_URL:-nats://127.0.0.1:4223}
export ORKIA_BIND_ADDR=${ORKIA_BIND_ADDR:-127.0.0.1:8080}
export ORKIA_FRONTEND_URL=${ORKIA_FRONTEND_URL:-http://localhost:4174}
export ORKIA_PUBLIC_URL=${ORKIA_PUBLIC_URL:-http://localhost:8080}
export ORKIA_COOKIE_SECURE=false
export ORKIA_GITHUB_APP_ID=${RIFTR__GITHUB__APP_ID}
export ORKIA_GITHUB_CLIENT_ID=${RIFTR__GITHUB__CLIENT_ID}
export ORKIA_GITHUB_CLIENT_SECRET=${RIFTR__GITHUB__CLIENT_SECRET}
export ORKIA_GITHUB_WEBHOOK_SECRET=${RIFTR__GITHUB__WEBHOOK_SECRET}
export ORKIA_GITHUB_APP_SLUG=${RIFTR__GITHUB__APP_SLUG}
export ORKIA_GITHUB_PRIVATE_KEY_PEM="$(<${RIFTR__GITHUB__PRIVATE_KEY_PATH})"
export ORKIA_TOKEN_ENCRYPTION_KEY="$(<${token_key_file})"
export RUST_LOG=${RUST_LOG:-orkia=debug,tower_http=info}

cd ${backend_root}
docker compose up -d
DATABASE_URL=${ORKIA_DATABASE_URL} cargo run -p orkia-migration -- up

child_pids=()
cleanup() {
  trap - INT TERM EXIT
  for child_pid in ${child_pids}; do
    kill ${child_pid} 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

cargo run -p orkia-server &
child_pids+=($!)
cargo run -p orkia-worker &
child_pids+=($!)
(cd ${frontend_root} && npm run dev -- --host 127.0.0.1 --port 4174) &
child_pids+=($!)

print "Orkia frontend: ${ORKIA_FRONTEND_URL}"
print "Orkia GraphQL: ${ORKIA_PUBLIC_URL}/graphql"
wait
