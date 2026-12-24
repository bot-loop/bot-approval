#!/usr/bin/env bash
# migrations/를 배포와 같은 도구(bot-migrate)로 적용해 파일 검사와 확장·축소 순서를 확인한다.
# 규칙은 bot-loop/bot-deploy의 docs/design/tasks/dp-migrate.md. 시험용 Postgres 컨테이너는 끝나면 지운다.
set -euo pipefail
cd "$(dirname "$0")/.."

tool=github.com/bot-loop/bot-deploy/tools/migrate@638a7559a1806368f738dcd1f1d414155fbb47aa
tmp=$(mktemp -d)
db=
cleanup() {
  [ -z "$db" ] || docker rm -f -v "$db" >/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT

GOBIN=$tmp go install "$tool"

# 도구는 PGSSLMODE=verify-full만 받는다
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=migrations-test \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$tmp/server.key" -out "$tmp/server.crt" 2>"$tmp/openssl.log" ||
  { cat "$tmp/openssl.log" >&2; exit 1; }

sql() { docker exec "$db" psql -qXAt -v ON_ERROR_STOP=1 -U postgres "$@"; }
accepts_tcp() { docker exec "$db" pg_isready -q -h 127.0.0.1; }
uses_tls() { [ "$(sql -c 'SHOW ssl')" = on ]; }
wait_for() {
  for _ in $(seq 180); do
    ! "$1" || return 0
    sleep 1
  done
  echo "180초 안에 끝나지 않음: $1" >&2
  return 1
}

db=$(docker run -d -e POSTGRES_PASSWORD=postgres -p 127.0.0.1::5432 postgres:18 -c fsync=off)
wait_for accepts_tcp # 이미지는 초기화 중에 TCP를 열지 않는다
for file in server.key server.crt; do
  # shellcheck disable=SC2016 # PGDATA는 컨테이너의 값
  docker exec -i -u postgres "$db" sh -c 'umask 077; cat >"$PGDATA/$1"' sh "$file" <"$tmp/$file"
done
# 마이그레이션 역할은 superuser가 아닌 DB 소유자. 나머지 둘은 도구가 권한을 주는 서비스 역할
sql -c "ALTER SYSTEM SET ssl = on" -c "SELECT pg_reload_conf()" \
  -c "CREATE ROLE runtime LOGIN PASSWORD 'runtime'" \
  -c "CREATE ROLE bot_approval" -c "CREATE ROLE bot_runtime" >/dev/null
wait_for uses_tls

printf runtime >"$tmp/password"
address=$(docker port "$db" 5432/tcp)
export MIGRATE_SERVICE=bot-approval MIGRATE_PASSWORD_FILE=$tmp/password
export PGHOST=127.0.0.1 PGPORT=${address##*:} PGDATABASE=runtime PGUSER=runtime
export PGSSLMODE=verify-full PGSSLROOTCERT=$tmp/server.crt

new_db() { sql -c "DROP DATABASE IF EXISTS runtime" -c "CREATE DATABASE runtime OWNER runtime"; }
# deploy <배포 이름> <폴더>
deploy() { MIGRATE_RELEASE=$1 "$tmp/migrate" up -dir "$2"; }
# first <개수>는 앞에서부터 그 수만큼의 파일만 든 폴더
first() {
  local dir=$tmp/first-$1 files=(migrations/*.sql)
  mkdir -p "$dir"
  cp "${files[@]:0:$1}" "$dir"
  echo "$dir"
}

echo "== 처음 배포하는 DB에 모든 파일을 적용"
new_db
deploy next migrations

echo "== 0003을 앞 배포에서 적용했으면 0004를 적용"
new_db
deploy previous "$(first 3)"
deploy next "$(first 4)"

echo "== 0003과 0004가 한 배포에 있으면 거부"
new_db
deploy previous "$(first 2)"
if deploy next "$(first 4)" 2>"$tmp/err"; then
  echo "앞 배포가 0003을 적용하지 않았는데 0004를 적용함" >&2
  exit 1
fi
cat "$tmp/err"
grep -qF "0004_drop_proposal_content.sql: 0003를 앞 배포에서 먼저 적용해야 함" "$tmp/err"
