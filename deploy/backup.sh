#!/bin/sh
# /srv/inkstone/scripts/backup.sh   (chmod 750, 属主 inkstone)
# 不停服热备：VACUUM INTO，不复制 -wal，不依赖 Node 进程活着。
set -eu
DB=${DB_PATH:-/srv/inkstone/db/app.db}
DIR=${BACKUP_DIR:-/srv/inkstone/backup}
DAY=$(date +%F)
TMP="$DIR/app-$DAY.db"
mkdir -p "$DIR"
rm -f "$TMP"
sqlite3 "$DB" "VACUUM INTO '$TMP'"
gzip -f "$TMP"
find "$DIR" -name 'app-*.db.gz' -mtime +14 -delete
echo "$(date -Is) backup ok $(ls -lh "$TMP".gz | awk '{print $5}')"

# 同盘备份不算备份：每周从本机拉一次（scp），主密钥单独放密码管理器。
