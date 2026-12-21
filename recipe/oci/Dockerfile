# Build only in the explicitly admitted disposable ARM64 preparation VM.
FROM docker.io/library/ubuntu@sha256:90aa95dc2dc1c90f4757324b71c82f19bcafc69e46b22ac44fa3aeef7541a563
WORKDIR /kit
# Apt authenticates the timestamped Canonical snapshot. No apt/download in runtime.
RUN set -eu; \
    test "$(dpkg --print-architecture)" = arm64; \
    printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; \
    chmod 0755 /usr/sbin/policy-rc.d; \
    apt-get -S 20261221T000000Z update; \
    DEBIAN_FRONTEND=noninteractive apt-get -S 20261221T000000Z install -y --no-install-recommends \
      ca-certificates openssl python3 \
      libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 \
      libcairo2 libcups2t64 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0t64 \
      libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 \
      libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
      libfontconfig1 libfreetype6 fonts-liberation; \
    test "$(stat -c '%u' /usr/bin/openssl)" = 0; \
    rm -f /usr/sbin/policy-rc.d; \
    rm -rf /var/lib/apt/lists/*; \
    dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' | LC_ALL=C sort >/kit/ubuntu-installed.tsv
COPY --chown=0:0 preflight.py /kit/preflight.py
COPY --chown=0:0 pins.json /kit/pins.json
COPY --chown=0:0 oci_adapter.py /kit/oci_adapter.py
RUN --network=none set -eu; \
    printf '%s  %s\n' 573f2930eeb7055c604588e11225be9db30b3b596b8369dbf4c83d8e20c5d5df /kit/pins.json | sha256sum -c; \
    python3 -IB /kit/oci_adapter.py /kit/preflight.py /kit/oci_preflight.py
# Inputs produced by exact preflight.py acquire in the separate public preparation.
COPY --chown=0:0 downloads/ /kit/downloads/
RUN --network=none python3 -IB -c 'import runpy,pathlib; q=runpy.run_path("/kit/preflight.py"); m=q["approved_manifest"](pathlib.Path("/kit/pins.json"),"573f2930eeb7055c604588e11225be9db30b3b596b8369dbf4c83d8e20c5d5df"); p=pathlib.Path("/kit/downloads"); rows=q["acquisition_rows"](m); assert {x.name for x in p.iterdir()}=={x["name"] for x in rows}; assert all(q["digest"](p/x["name"],x.get("size") or x.get("max_size"))==x["sha256"] and ("size" not in x or (p/x["name"]).stat().st_size==x["size"]) for x in rows)'
USER 20001:20001
ENTRYPOINT ["/usr/bin/python3","-IB","/kit/oci_preflight.py","verify","--manifest","/kit/pins.json","--manifest-pin","573f2930eeb7055c604588e11225be9db30b3b596b8369dbf4c83d8e20c5d5df","--downloads","/kit/downloads","--stage","/work/preflight"]
