#!/usr/bin/env bash
# A shared sensor against a published platform: it enrolls the way an install
# does it, runs with its default settings, and does one job.
#
#   scripts/platform-test.sh <platform image> <sensor image>
#
# The job is a certificate transparency lookup: the platform signs it and
# hands it out, the sensor fetches it, asks the public logs and answers. A
# sensor can look healthy (enrolled, sending heartbeats) and still be refused
# everything else; only a job that comes back shows that it works. At the end
# the platform refuses the sensor's key for a while: the sensor's own health
# check has to say so, and to recover.
#
# Needs docker, curl and openssl. Everything it starts carries the label
# below and is removed at the end.
set -euo pipefail

platform="${1:?usage: platform-test.sh <platform image> <sensor image>}"
sensor="${2:?usage: platform-test.sh <platform image> <sensor image>}"
here="$(cd "$(dirname "$0")/.." && pwd)"
label=openctem-platform-test
name=opt-$$
host=ctem.example.test
work=$(mktemp -d)

cleanup() {
  docker ps -aq --filter "label=$label=$name" | xargs -r docker rm -f -v >/dev/null 2>&1 || true
  docker volume ls -q --filter "label=$label=$name" | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
run() { docker run -d --label "$label=$name" --network "$name" "$@" >/dev/null; }
sql() { docker exec -i "$name-pg" psql -U openctem -d openctem -qtA -v ON_ERROR_STOP=1 -c "$1"; }
fail() {
  echo "FAIL: $*" >&2
  echo "--- sensor" >&2
  docker logs --tail 60 "$name-sensor" >&2 2>&1 || true
  echo "--- platform" >&2
  docker logs "$name-platform" 2>&1 | grep -v http.log.access | tail -30 >&2 || true
  exit 1
}

echo "== platform $platform"
docker network create --label "$label=$name" "$name" >/dev/null
db=$(openssl rand -hex 16) redis=$(openssl rand -hex 20)
run --name "$name-pg" --network-alias pg --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=openctem -e POSTGRES_PASSWORD="$db" -e POSTGRES_DB=openctem postgres:17-alpine
run --name "$name-redis" --network-alias redis redis:7-alpine redis-server --requirepass "$redis"
for _ in $(seq 60); do docker exec "$name-pg" psql -U openctem -d openctem -c 'select 1' >/dev/null 2>&1 && break; sleep 1; done
sleep 3 # the image restarts PostgreSQL once after its first start
# development: the datastores of this throwaway stack have no TLS.
(umask 077; cat >"$work/platform.env") <<ENV
OPENCTEM_HOSTNAME=$host
OPENCTEM_TLS_MODE=internal
APP_URL=https://$host
PLATFORM_CA_CERT_FILE=/data/ca/openctem-root-ca.crt
OPENCTEM_ADMIN_SITE=off
APP_ENV=development
AUTH_PROVIDER=local
APP_ENCRYPTION_KEY=$(openssl rand -hex 32)
FINGERPRINT_KEY=$(openssl rand -hex 32)
DB_HOST=pg
DB_PORT=5432
DB_NAME=openctem
DB_SSLMODE=disable
DB_USER=openctem
DB_PASSWORD=$db
REDIS_HOST=redis
REDIS_PORT=6379
REDIS_PASSWORD=$redis
ENV
docker volume create --label "$label=$name" "$name-data" >/dev/null
run --name "$name-platform" --network-alias "$host" -v "$name-data:/data" --env-file "$work/platform.env" "$platform"
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-platform")
up=
for _ in $(seq 100); do
  docker cp "$name-platform:/data/ca/openctem-root-ca.crt" "$work/ca.crt" >/dev/null 2>&1 &&
    curl -fsS -m 5 --cacert "$work/ca.crt" --resolve "$host:443:$ip" "https://$host/health" >/dev/null 2>&1 && { up=1; break; }
  sleep 3
done
[ -n "$up" ] || fail "the platform did not start"
# -print-secrets: this stack sends no mail. The links it prints are not shown.
docker exec "$name-platform" /opt/openctem/api/bootstrap-admin -print-secrets -no-backup -email=admin@example.com \
  -org-name=Example -org-slug=example -org-owner-email=owner@example.com >"$work/bootstrap.log" 2>&1 ||
  fail "no organization: $(grep -iE 'error|refus' "$work/bootstrap.log" | grep -v 'token=' || true)"
org=$(sql "select id from tenants where slug = 'example'")

echo "== shared sensor $sensor, default settings"
letters=$(openssl rand -base64 200 | tr -dc A-Za-z0-9)
token=octe_${letters:0:49}
docker exec -e TOKEN="$token" "$name-platform" /opt/openctem/api/bootstrap-admin sensor-token \
  -from-env TOKEN -name=shared -reason="platform test" >/dev/null 2>&1 || fail "the enrollment token was not registered"
printf 'apiVersion: openctem.io/sensor-policy/v1\ntargets: {allow_private: false}\n' >"$work/policy.yaml"
chmod 755 "$work"; chmod 644 "$work/policy.yaml"
pin=$(openssl x509 -in "$work/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
docker volume create --label "$label=$name" "$name-state" >/dev/null
run --name "$name-sensor" --hostname shared --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --security-opt "seccomp=$here/docker/seccomp/sensor.json" --tmpfs /tmp:rw,exec,size=1g \
  -v "$name-state:/var/lib/openctem" -v "$work/policy.yaml:/etc/openctem/sensor-policy.yaml:ro" \
  -e SENSOR_API_URL="https://$host" -e SENSOR_CA_SHA256="$pin" -e SENSOR_NAME=shared \
  -e SENSOR_INSTANCE_ENROLLMENT_TOKEN="$token" -e SENSOR_SHARED_MODE=1 -e SENSOR_SANDBOX=required \
  -e SENSOR_SANDBOX_NETWORK=required -e SENSOR_LOCAL_POLICY=/etc/openctem/sensor-policy.yaml "$sensor"
state=
for _ in $(seq 45); do
  state=$(sql "select health || ' ' || ('lookup.ct@1' = any(effective_capabilities)) from sensors where name = 'shared' and scope = 'instance'")
  [ "$state" = "online true" ] && break
  sleep 2
done
[ "$state" = "online true" ] || fail "the shared sensor is '$state', want online and offering lookup.ct@1"

echo "== one lookup"
job=$(sql "insert into sensor_lookup_jobs (id, tenant_id, capability, tool, target, input, expires_at)
  values (gen_random_uuid(), '$org', 'lookup.ct@1', 'ctlog', 'example.com', '{\"domain\":\"example.com\"}', now() + interval '10 minutes') returning id")
answer=
for _ in $(seq 60); do
  answer=$(sql "select status || ' ' || coalesce(nullif(error_code, ''), '-') || ' ' || (sensor_id is not null) || ' ' || coalesce(length(result::text), 0) from sensor_lookup_jobs where id = '$job'")
  case "$answer" in open* | claimed*) sleep 3 ;; *) break ;; esac
done
echo "   $answer"
case "$answer" in
  "done - true "*) echo "PASS: the shared sensor did its job" ;;
  # The sensor fetched the signed job and answered it, but the public logs did
  # not answer the sensor in time: not a fault of what is tested here. Any
  # other error code is one.
  "failed timeout true "*) echo "PASS: the shared sensor fetched and answered the job (the public logs did not: $answer)" ;;
  *) fail "the lookup is '$answer': the sensor looks online but does no work" ;;
esac

echo "== the sensor's own health check"
health() { # health <exit code> <start of the line> [flag]: waits for that answer
  local line='' rc=0
  for _ in $(seq 80); do
    rc=0
    line=$(docker exec "$name-sensor" /usr/local/bin/openctemio-sensor health ${3:+"$3"} 2>&1) || rc=$?
    case "$rc $line" in "$1 $2"*) echo "   $line"; return ;; esac
    sleep 3
  done
  fail "health ${3:-} says '$line' (exit $rc), want '$2' (exit $1)"
}
key="sensor_id = (select id from sensors where name = 'shared' and scope = 'instance')"
health 0 working
sql "update sensor_keys set status = 'revoked', revoked_at = now() where $key" >/dev/null
health 1 "refused by the platform (http_401)"
health 0 "refused by the platform" --live
sql "update sensor_keys set status = 'active', revoked_at = null where $key" >/dev/null
health 0 working
# One line for the whole refusal, not one for every request that meets it.
said=$(docker logs "$name-sensor" 2>&1 | grep -cE '\[connection\] the platform rejected|lookup jobs: http 401' || true)
[ "$said" = 1 ] || fail "the refusal was logged $said times, want once"
echo "PASS: healthy, refused, healthy"
