#!/bin/sh
# /srv/inkstone/scripts/prune.sh   (chmod 750, 属主 inkstone)
# 与 node server.js prune 同一口径：生成记录/审计按 30 天删，令牌按过期删。
# 用 sqlite3 CLI 写，是因为它不依赖 Node 进程活着。
set -eu
DB=${DB_PATH:-/srv/inkstone/db/app.db}
DAYS=${RETENTION_DAYS:-30}
NOW=$(( $(date +%s) * 1000 ))
CUT=$(( NOW - DAYS * 86400000 ))
sqlite3 "$DB" "PRAGMA busy_timeout=15000;
  DELETE FROM generations        WHERE received_at < $CUT;
  DELETE FROM issued_credentials WHERE revoked_at IS NOT NULL AND revoked_at < $CUT;
  DELETE FROM auth_tokens        WHERE expires_at < $NOW;
  DELETE FROM audit_log          WHERE at < $CUT;
  PRAGMA wal_checkpoint(TRUNCATE);"
echo "$(date -Is) prune ok cut=$CUT days=$DAYS"
