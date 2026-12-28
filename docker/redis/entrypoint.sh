#!/bin/sh
set -eu

SECRET_FILE="/run/secrets/redis_password"
if [ ! -f "$SECRET_FILE" ]; then
  echo "Missing required Redis password secret." >&2
  exit 1
fi

REDIS_PW="$(tr -d '\r\n' < "$SECRET_FILE")"
if [ "${#REDIS_PW}" -lt 32 ]; then
  echo "Redis password secret must be at least 32 characters." >&2
  exit 1
fi

REDIS_USER="${REDIS_USERNAME:-breachlab_app}"
ACL_FILE="/tmp/users.acl"

umask 077
rm -f "$ACL_FILE"
{
  printf 'user default off\n'
  printf 'user %s on >%s ~* &* +ping +@read +@write +@keyspace +@hash +@list +@set +@sortedset +@string +@stream +@pubsub +@transaction +@scripting +@connection -flushall -flushdb -config -debug -module -shutdown -slaveof -replicaof -acl -migrate -restore -save -bgsave -bgrewriteaof -script -swapdb -client|kill\n' "$REDIS_USER" "$REDIS_PW"
} > "$ACL_FILE"
chmod 400 "$ACL_FILE"
unset REDIS_PW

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
