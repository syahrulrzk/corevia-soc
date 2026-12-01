#!/usr/bin/env bash
# Tes integrasi core-api: isolasi tenant dan validasi input lewat HTTP, terhadap database dev.
set -euo pipefail
source "$(dirname "$(readlink -f "$0")")/lib.sh"
url() { echo "postgresql://$(env_get "DB_${1}_USER"):$(env_get "DB_${1}_PASSWORD")@$(env_get DB_HOST):$(env_get DB_PORT)/$(env_get DB_NAME)"; }
cd "$root_dir/services"
CORE_TEST_APP_DB="$(url APP)" CORE_TEST_OWNER_DB="$(url OWNER)" go test -count=1 -v -run 'TestAPI|TestWorker' ./cmd/core-api ./cmd/worker
