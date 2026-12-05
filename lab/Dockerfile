# php2shell-lab clone - PHP2Shell (CVE-2026-109618 / CVE-2026-109619) research target.
#
# [SEC] This image is DELIBERATELY VULNERABLE. It pins PHP to a pre-patch revision
#       and reproduces the target's weak session and function-exposure settings on
#       purpose. It must never be published, bound to a routable interface, or run
#       outside the lab. run.sh enforces loopback-only binding.
# Era-matched base. The rolling ubuntu:24.04 tag carries current (2026) packages,
# whose libs are newer than anything the Dec-2024 snapshot offers - the snapshot's
# libncurses6 and perl demand strictly-equal versions of libtinfo6/perl-base, so the
# two sets cannot be satisfied together. This dated tag was published 2024-12-03,
# alongside the target's own Build Date of Dec 2 2024.
ARG BASE_IMAGE=ubuntu:noble-20241118.1
FROM ${BASE_IMAGE}

# Ubuntu archive snapshot predating USN-8948-1 by ~22 months. This is what makes
# the image vulnerable: apt cannot see the fix because the fix did not exist yet.
ARG SNAPSHOT=20250115T000000Z

# Exact revisions observed on / inferred for php2shell-lab.
ARG PHP_PKG_VERSION=8.3.6-0ubuntu0.24.04.3
ARG MCRYPT_VERSION=3:1.0.5-4ubuntu1
ARG PMA_VERSION=4:5.2.1+dfsg-3

# Bring base packages to the snapshot's updates pocket. With an era-matched base this
# resolves cleanly and yields the package set a real Dec 2024 host would have run.
# It matters because glibc's allocator shapes heap layout, and heap layout is the
# whole game in use-after-free work.
ARG PIN_BASE=1

ENV DEBIAN_FRONTEND=noninteractive LANG=C

# The snapshot archive is HTTPS-only (plain http 301s), so TLS trust must exist
# before sources are switched. Done against the base image's own sources.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Repoint every pocket at the frozen snapshot. The release pocket is required as
# well as updates: mcrypt and phpmyadmin never received updates and exist only there.
RUN rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list \
 && { \
      echo "# Frozen Ubuntu archive snapshot ${SNAPSHOT} - predates USN-8948-1."; \
      echo "# Do not add live mirrors; an apt upgrade would silently patch the bug."; \
      for pocket in noble noble-updates noble-security; do \
        echo "deb https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT} ${pocket} main universe"; \
      done; \
    } > /etc/apt/sources.list \
 && apt-get update

RUN if [ "${PIN_BASE}" = "1" ]; then \
      apt-get -y --allow-downgrades dist-upgrade \
      || { echo "ERROR: base pin to ${SNAPSHOT} failed. Rebuild with --build-arg PIN_BASE=0"; exit 1; }; \
    fi

# phpmyadmin's postinst prompts for database wiring. Preseed it off - the DB is
# wired by hand below so the socket path matches the target exactly.
RUN echo "phpmyadmin phpmyadmin/dbconfig-install boolean false" | debconf-set-selections \
 && echo "phpmyadmin phpmyadmin/reconfigure-webserver multiselect apache2" | debconf-set-selections

# [SEC] Pinned with '=' on every PHP package. Without the pins apt resolves to the
#       newest candidate, which on any live mirror is the PATCHED build - the one
#       thing this image must not contain.
RUN apt-get install -y --no-install-recommends \
      apache2 \
      libapache2-mod-php8.3="${PHP_PKG_VERSION}" \
      php8.3-common="${PHP_PKG_VERSION}" \
      php8.3-mysql="${PHP_PKG_VERSION}" \
      php8.3-opcache="${PHP_PKG_VERSION}" \
      php8.3-xml="${PHP_PKG_VERSION}" \
      php8.3-gd="${PHP_PKG_VERSION}" \
      php8.3-mbstring="${PHP_PKG_VERSION}" \
      php8.3-zip="${PHP_PKG_VERSION}" \
      php8.3-curl="${PHP_PKG_VERSION}" \
      php8.3-bz2="${PHP_PKG_VERSION}" \
      php8.3-readline="${PHP_PKG_VERSION}" \
      php8.3-mcrypt="${MCRYPT_VERSION}" \
      mariadb-server \
      phpmyadmin="${PMA_VERSION}" \
      gdb strace ltrace curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# [SEC] Hold the packages. A stray 'apt upgrade' inside a long-lived container
#       would patch PHP2Shell mid-experiment and silently invalidate every result.
RUN apt-mark hold apache2 libapache2-mod-php8.3 php8.3-common php8.3-mysql \
      php8.3-opcache php8.3-xml php8.3-gd php8.3-mbstring php8.3-zip php8.3-curl \
      php8.3-bz2 php8.3-readline php8.3-mcrypt

# Fail the build rather than ship a near-miss: assert the installed module is the
# vulnerable revision and that the extension set matches the target's 34 conf.d files.
COPY build/expected-confd.txt /tmp/expected-confd.txt
RUN set -e; \
    got="$(dpkg-query -W -f='${Version}' libapache2-mod-php8.3)"; \
    [ "$got" = "${PHP_PKG_VERSION}" ] || { echo "ERROR: mod_php is $got, expected ${PHP_PKG_VERSION}"; exit 1; }; \
    ls -1 /etc/php/8.3/apache2/conf.d/ | sed 's#.*/##' | sort > /tmp/actual-confd.txt; \
    if ! diff -u /tmp/expected-confd.txt /tmp/actual-confd.txt; then \
      echo "ERROR: extension set differs from php2shell-lab (see diff above)"; exit 1; \
    fi; \
    echo "OK: mod_php ${PHP_PKG_VERSION}, $(wc -l < /tmp/actual-confd.txt) conf.d files match target"

# mod_php is not thread-safe, so the target necessarily runs prefork. Assert it
# rather than trusting the package's MPM switch to have happened.
RUN a2dismod -f mpm_event mpm_worker 2>/dev/null || true; \
    a2enmod mpm_prefork php8.3 rewrite ssl http2 headers access_compat auth_basic >/dev/null; \
    apache2ctl -M 2>/dev/null | grep -q prefork \
      || { echo "ERROR: prefork MPM not active; mod_php would not load"; exit 1; }

# Appended to the main php.ini rather than dropped into conf.d. A conf.d file
# would make the container report 35 'Additional .ini files parsed' where the
# target reports 34, which is a visible fingerprint difference. php.ini is read
# before conf.d, so this relies on the packaged conf.d snippets only declaring
# extensions (they do) rather than setting directives we override.
COPY build/99-php2shell-lab.ini /tmp/php2shell-lab.ini
RUN cat /tmp/php2shell-lab.ini >> /etc/php/8.3/apache2/php.ini && rm -f /tmp/php2shell-lab.ini
COPY build/apache-php2shell-lab.conf /etc/apache2/conf-available/zz-php2shell-lab.conf
COPY build/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY www/ /var/www/html/

RUN a2enconf zz-php2shell-lab >/dev/null \
 && chmod +x /usr/local/bin/entrypoint.sh \
 && install -d -o www-data -g www-data -m 0733 /var/lib/php/sessions \
 && install -d -o www-data -g www-data -m 0755 /var/cache/apache2/cores \
 && install -d -o mysql -g mysql -m 0755 /var/run/mysqld \
 && ln -sfn /usr/share/phpmyadmin /var/www/html/phpmyadmin

EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS -o /dev/null http://127.0.0.1/dashboard/phpinfo.php || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
