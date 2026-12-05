#!/bin/sh
# Starts the lab target: MariaDB on the target's socket path, then Apache in the
# foreground as PID 1's child so container lifecycle tracks the web server.
set -eu

CORE_DIR=/var/cache/apache2/cores
SOCKET_DIR=/var/run/mysqld
DATADIR=/var/lib/mysql

# Apache's "Hostname:Port" in phpinfo derives from host resolution. localhost
# resolves via the default /etc/hosts entry, so nothing normally needs adding.
if ! grep -q " localhost\$" /etc/hosts 2>/dev/null; then
    echo "127.0.0.1 localhost" >> /etc/hosts
fi

# Prefork children inherit this limit. Without it RLIMIT_CORE is 0 and a crashing
# worker produces no dump - which is the entire point of the debug harness.
ulimit -c unlimited || echo "warn: could not raise core limit; dumps unavailable"

install -d -o www-data -g www-data -m 0755 "$CORE_DIR"
install -d -o mysql -g mysql -m 0755 "$SOCKET_DIR"

if [ ! -d "$DATADIR/mysql" ]; then
    echo "[entrypoint] initialising MariaDB datadir"
    mariadb-install-db --user=mysql --datadir="$DATADIR" --auth-root-authentication-method=normal >/dev/null 2>&1 \
        || echo "warn: mariadb-install-db reported errors; continuing"
fi

echo "[entrypoint] starting MariaDB"
mariadbd --user=mysql --datadir="$DATADIR" --socket="$SOCKET_DIR/mysqld.sock" \
         --skip-networking --pid-file=/run/mysqld/mysqld.pid >/var/log/mysql-lab.log 2>&1 &

# Wait for the socket, but never block the lab on it: PHP2Shell lives in PHP's
# request parser and needs no database, so a DB fault must not gate the research.
waited=0
while [ ! -S "$SOCKET_DIR/mysqld.sock" ] && [ "$waited" -lt 30 ]; do
    sleep 1
    waited=$((waited + 1))
done
if [ -S "$SOCKET_DIR/mysqld.sock" ]; then
    echo "[entrypoint] MariaDB socket up after ${waited}s"
else
    echo "[entrypoint] WARN: MariaDB socket absent after ${waited}s - see /var/log/mysql-lab.log"
fi

echo "[entrypoint] PHP: $(dpkg-query -W -f='${Version}' libapache2-mod-php8.3)"
echo "[entrypoint] starting Apache (prefork, MaxConnectionsPerChild 0)"
exec apache2ctl -D FOREGROUND
