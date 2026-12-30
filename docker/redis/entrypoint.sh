#!/bin/sh
set -eu

SECRET_FILE="/run/secrets/redis_password"
PROXY_SECRET_FILE="/run/secrets/redis_proxy_password"
if [ ! -f "$SECRET_FILE" ] || [ ! -f "$PROXY_SECRET_FILE" ]; then
  echo "Missing required Redis password secret." >&2
  exit 1
fi

REDIS_PW="$(tr -d '\r\n' < "$SECRET_FILE")"
REDIS_PROXY_PW="$(tr -d '\r\n' < "$PROXY_SECRET_FILE")"
if [ "${#REDIS_PW}" -lt 32 ] || [ "${#REDIS_PROXY_PW}" -lt 32 ]; then
  echo "Redis password secrets must be at least 32 characters." >&2
  exit 1
fi
if [ "$REDIS_PW" = "$REDIS_PROXY_PW" ]; then
  echo "Redis app and proxy passwords must be distinct." >&2
  exit 1
fi

REDIS_USER="${REDIS_USERNAME:-breachlab_app}"
REDIS_PROXY_USER="${REDIS_PROXY_USERNAME:-breachlab_proxy}"
if [ "$REDIS_USER" = "$REDIS_PROXY_USER" ]; then
  echo "Redis app and proxy usernames must be distinct." >&2
  exit 1
fi
ACL_FILE="/tmp/users.acl"

umask 077
rm -f "$ACL_FILE"
{
  printf 'user default off\n'
  printf 'user %s on >%s ~* &* +ping +time +@read +@write +@keyspace +@hash +@list +@set +@sortedset +@string +@stream +@pubsub +@transaction +@scripting +@connection -flushall -flushdb -config -debug -module -shutdown -slaveof -replicaof -acl -migrate -restore -save -bgsave -bgrewriteaof -script -swapdb -client|kill\n' "$REDIS_USER" "$REDIS_PW"
  printf 'user %s on >%s resetkeys %%R~global:kill_switch %%R~proj:*:kill_switch %%R~proj:*:scope_version %%R~proj:*:scope_hash %%R~proj:*:passthrough_hash %%R~bcfg:* %%RW~budget:* %%RW~conc:* resetchannels &kill_switch:events &scope:events &authz:events &proxy_creds:revocations &ca:events -@all +ping +get +mget +set +del +incrby +decrby +expire +pexpire +ttl +pttl +zadd +zrem +zremrangebyscore +zcard +zscore +time +eval +evalsha +subscribe +unsubscribe +quit +client|setname +hello\n' "$REDIS_PROXY_USER" "$REDIS_PROXY_PW"
} > "$ACL_FILE"
chmod 400 "$ACL_FILE"
unset REDIS_PW REDIS_PROXY_PW

exec redis-server \
  --aclfile "$ACL_FILE" \
  --bind 0.0.0.0 \
  --port 6379 \
  --protected-mode yes \
  --appendonly yes \
  --dir /data \
  --save "60 1000" \
  --maxmemory 256mb \
  --maxmemory-policy noeviction
