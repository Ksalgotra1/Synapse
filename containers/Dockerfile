# ---------------------------------------------------------------------------
# Builder stage: compile static Go tools so Go toolchain (~225MB) and build
# caches never enter the runtime image.
# ---------------------------------------------------------------------------
FROM kalilinux/kali-rolling:latest AS gobuilder

RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get install -y --no-install-recommends golang-go git ca-certificates

ENV GOBIN=/out/bin
ENV CGO_ENABLED=0
RUN mkdir -p /out/bin && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/cvemap/cmd/vulnx@latest && \
    go install -v github.com/jaeles-project/gospider@latest && \
    go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest && \
    go install -v golang.org/x/vuln/cmd/govulncheck@latest && \
    go install -v github.com/fullstorydev/grpcurl/cmd/grpcurl@v1.9.4

RUN git clone --depth 1 --branch v1.8.0 https://github.com/projectdiscovery/katana.git /tmp/katana && \
    cd /tmp/katana && \
    go get github.com/jackc/pgx/v5@v5.9.0 && \
    go mod tidy && \
    go build -o /out/bin/katana ./cmd/katana

RUN GOBIN=/out/gitleaks go install -v -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" github.com/zricethezav/gitleaks/v8@v8.30.1

# ---------------------------------------------------------------------------
# Builder stage: compile Orange-OpenSource Hurl against Kali's native
# libxml2 & libcurl4 ABI so zero Rust toolchain enters the runtime image.
# ---------------------------------------------------------------------------
FROM kalilinux/kali-rolling:latest AS hurlbuilder

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        cargo pkg-config gcc libc6-dev clang libclang-dev \
        libxml2-dev libcurl4-openssl-dev libssl-dev ca-certificates

ARG HURL_VERSION=8.0.1
RUN LIBCLANG_DIR="$(dirname "$(find /usr/lib -name 'libclang.so' -o -name 'libclang-*.so*' 2>/dev/null | head -n 1)")" && \
    export LIBCLANG_PATH="${LIBCLANG_DIR}" && \
    cargo install --locked --root /out hurl --version "${HURL_VERSION}" && \
    cargo install --locked --root /out hurlfmt --version "${HURL_VERSION}" && \
    strip /out/bin/hurl /out/bin/hurlfmt

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM kalilinux/kali-rolling:latest

LABEL description="SYNAPSE Unified Kali + Caido + Polyglot SAST Sandbox"

RUN apt-get update && \
    apt-get install -y kali-archive-keyring sudo && \
    apt-get update && \
    apt-get upgrade -y

RUN useradd -m -s /bin/bash pentester && \
    usermod -aG sudo pentester && \
    echo "pentester ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers && \
    touch /home/pentester/.hushlogin

RUN mkdir -p /home/pentester/tools /app/certs && \
    chown -R pentester:pentester /app/certs /home/pentester/tools

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget curl git vim nano unzip tar \
    apt-transport-https ca-certificates gnupg lsb-release \
    software-properties-common \
    gcc g++ make pkg-config libc6-dev libnode-dev \
    python3 python3-pip python3-venv python3-setuptools \
    net-tools dnsutils whois \
    file xxd \
    jq parallel ripgrep grep \
    less procps htop \
    iproute2 iputils-ping netcat-traditional \
    nmap ncat ndiff \
    sqlmap nuclei subfinder naabu ffuf \
    nodejs npm pipx \
    golang-go \
    libcap2-bin \
    gdb \
    libnss3-tools \
    sqlite3 redis-tools redis-server postgresql-client protobuf-compiler dirb \
    libcurl4 \
    chromium fonts-liberation && \
    (apt-get install -y --no-install-recommends libxml2-16 || apt-get install -y --no-install-recommends libxml2)

RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)

RUN mkdir -p /home/pentester/tools/wordlists && \
    ln -sfn /usr/share/dirb/wordlists /home/pentester/tools/wordlists/dirb && \
    chown -R pentester:pentester /home/pentester/tools/wordlists

USER pentester
RUN openssl ecparam -name prime256v1 -genkey -noout -out /app/certs/ca.key && \
    openssl req -x509 -new -key /app/certs/ca.key \
    -out /app/certs/ca.crt \
    -days 3650 \
    -subj "/C=US/ST=CA/O=SYNAPSE Security/CN=SYNAPSE Testing Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" && \
    openssl pkcs12 -export \
    -out /app/certs/ca.p12 \
    -inkey /app/certs/ca.key \
    -in /app/certs/ca.crt \
    -passout pass:"" \
    -name "SYNAPSE Testing Root CA" && \
    chmod 644 /app/certs/ca.crt && \
    chmod 600 /app/certs/ca.key && \
    chmod 600 /app/certs/ca.p12

USER root
RUN cp /app/certs/ca.crt /usr/local/share/ca-certificates/ca.crt && \
    update-ca-certificates

RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh

ARG WEBSOCAT_VERSION=1.14.1
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
        amd64) WS_ARCH="x86_64-unknown-linux-musl" ;; \
        arm64) WS_ARCH="aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported arch for websocat: ${ARCH}" >&2; exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/vi/websocat/releases/download/v${WEBSOCAT_VERSION}/websocat.${WS_ARCH}" \
        -o /usr/local/bin/websocat && \
    chmod 0755 /usr/local/bin/websocat && \
    /usr/local/bin/websocat --version

USER pentester
WORKDIR /tmp

COPY --from=gobuilder --chown=pentester:pentester /out/bin/ /home/pentester/go/bin/
COPY --from=hurlbuilder /out/bin/hurl /usr/local/bin/hurl
COPY --from=hurlbuilder /out/bin/hurlfmt /usr/local/bin/hurlfmt

RUN nuclei -update-templates

RUN pipx install arjun && \
    pipx install dirsearch && \
    pipx inject dirsearch 'setuptools<81' && \
    pipx install wafw00f

ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN npm install -g retire@latest && \
    npm install -g eslint@latest && \
    npm install -g js-beautify@latest && \
    npm install -g tsx@latest && \
    npm install -g @ast-grep/cli@latest && \
    npm install -g tree-sitter-cli@latest && \
    npm install -g node-gyp@latest && \
    npm install -g agent-browser@0.26.0 && \
    npm cache clean --force && \
    ln -sf ast-grep /home/pentester/.npm-global/lib/node_modules/@ast-grep/cli/sg && \
    /home/pentester/.npm-global/bin/tsx --version

ENV AGENT_BROWSER_EXECUTABLE_PATH=/usr/bin/chromium
ENV AGENT_BROWSER_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ENV AGENT_BROWSER_ARGS="--disable-blink-features=AutomationControlled,--no-first-run,--no-default-browser-check,--lang=en-US,--disable-background-networking,--disable-component-update,--disable-sync,--disable-domain-reliability,--metrics-recording-only,--no-pings,--disable-features=AutofillServerCommunication"
ENV AGENT_BROWSER_SCREENSHOT_DIR=/tmp/agent-browser-screenshots
ENV AGENT_BROWSER_IDLE_TIMEOUT_MS=180000
USER root
RUN set -eu; \
    { \
        for var in AGENT_BROWSER_EXECUTABLE_PATH AGENT_BROWSER_USER_AGENT \
                   AGENT_BROWSER_ARGS AGENT_BROWSER_SCREENSHOT_DIR \
                   AGENT_BROWSER_IDLE_TIMEOUT_MS; do \
            eval "value=\${$var}"; \
            printf 'export %s="${%s:-%s}"\n' "$var" "$var" "$value"; \
        done; \
    } > /tmp/agent-browser.sh; \
    install -m 0644 /tmp/agent-browser.sh /etc/profile.d/agent-browser.sh; \
    rm /tmp/agent-browser.sh; \
    env -i bash -lc 'test "${AGENT_BROWSER_IDLE_TIMEOUT_MS}" = "180000"'
USER pentester
RUN /home/pentester/.npm-global/bin/agent-browser doctor --offline --quick

RUN set -eux; \
    TS_PARSER_DIR="/home/pentester/.tree-sitter/parsers"; \
    mkdir -p "${TS_PARSER_DIR}"; \
    for repo in tree-sitter-java tree-sitter-javascript tree-sitter-python tree-sitter-go tree-sitter-bash tree-sitter-json tree-sitter-yaml tree-sitter-typescript; do \
        if [ "$repo" = "tree-sitter-yaml" ]; then \
            repo_url="https://github.com/tree-sitter-grammars/${repo}.git"; \
        else \
            repo_url="https://github.com/tree-sitter/${repo}.git"; \
        fi; \
        if [ ! -d "${TS_PARSER_DIR}/${repo}" ]; then \
            git clone --depth 1 "${repo_url}" "${TS_PARSER_DIR}/${repo}"; \
        fi; \
    done; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" "${TS_PARSER_DIR}/tree-sitter-typescript-typescript"; \
    fi; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" "${TS_PARSER_DIR}/tree-sitter-typescript-tsx"; \
    fi; \
    tree-sitter init-config >/dev/null 2>&1 || true; \
    TS_CONFIG="/home/pentester/.config/tree-sitter/config.json"; \
    mkdir -p "$(dirname "${TS_CONFIG}")"; \
    [ -f "${TS_CONFIG}" ] || printf '{}\n' > "${TS_CONFIG}"; \
    TMP_CFG="$(mktemp)"; \
    jq --arg p "${TS_PARSER_DIR}" '.["parser-directories"] = ((.["parser-directories"] // []) + [$p] | unique)' "${TS_CONFIG}" > "${TMP_CFG}"; \
    mv "${TMP_CFG}" "${TS_CONFIG}"

WORKDIR /home/pentester/tools
RUN git clone --depth 1 https://github.com/aravind0x7/JS-Snooper.git && \
    chmod +x JS-Snooper/js_snooper.sh && \
    git clone --depth 1 https://github.com/xchopath/jsniper.sh.git && \
    chmod +x jsniper.sh/jsniper.sh && \
    git clone --depth 1 https://github.com/ticarpi/jwt_tool.git && \
    chmod +x jwt_tool/jwt_tool.py && \
    rm -rf JS-Snooper/.git jsniper.sh/.git jwt_tool/.git

USER root

# Temporary build-time curl wrapper: dynamically probe DNS A records for GitHub/Fastly
# and pin the first reachable edge IP for the duration of the image build (removed before ENTRYPOINT).
RUN set -eux; \
    FASTLY_IP=""; \
    for ip in $(getent ahostsv4 raw.githubusercontent.com | awk '{print $1}' | sort -u); do \
        if /usr/bin/curl -fsSI --max-time 4 --resolve "raw.githubusercontent.com:443:${ip}" https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/README.md >/dev/null 2>&1; then \
            FASTLY_IP="${ip}"; \
            break; \
        fi; \
    done; \
    if [ -n "${FASTLY_IP}" ]; then \
        printf '%s\n' \
            '#!/bin/sh' \
            "exec /usr/bin/curl --resolve raw.githubusercontent.com:443:${FASTLY_IP} --resolve objects.githubusercontent.com:443:${FASTLY_IP} --resolve release-assets.githubusercontent.com:443:${FASTLY_IP} \"\$@\"" \
            > /usr/local/bin/curl; \
        chmod +x /usr/local/bin/curl; \
        echo "Pinned build-time GitHub CDN IP to ${FASTLY_IP}"; \
    fi

ARG TRUFFLEHOG_VERSION=3.99.2
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) TH_ARCH="amd64" ;; \
        aarch64|arm64) TH_ARCH="arm64" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    mkdir -p /home/pentester/.local/bin; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TH_ARCH}.tar.gz" \
        -o /tmp/th.tgz; \
    tar -xz -C /home/pentester/.local/bin -f /tmp/th.tgz trufflehog; \
    rm -f /tmp/th.tgz; \
    chmod 0755 /home/pentester/.local/bin/trufflehog; \
    /home/pentester/.local/bin/trufflehog --version; \
    chown -R pentester:pentester /home/pentester/.local
COPY --from=gobuilder /out/gitleaks/gitleaks /usr/local/bin/gitleaks

ARG TRIVY_VERSION=0.76.1
ARG TRIVY_SHA256_X86=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0
ARG TRIVY_SHA256_AARCH64=e174dff2a6dba5e3ae41f8d0537a6324405bd08132497340304c6b20e0f16a1f
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) TRIVY_ARCH="64bit"; TRIVY_SHA256="${TRIVY_SHA256_X86}" ;; \
        aarch64|arm64) TRIVY_ARCH="ARM64"; TRIVY_SHA256="${TRIVY_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/trivy.tgz; \
    echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f /tmp/trivy /tmp/trivy.tgz; \
    trivy --version

ENV TRIVY_CACHE_DIR=/home/pentester/.cache/trivy
RUN set -eux; \
    mkdir -p /home/pentester/.cache/trivy; \
    trivy image --download-db-only --cache-dir /home/pentester/.cache/trivy; \
    trivy version --cache-dir /home/pentester/.cache/trivy --format json \
        | jq -e '.VulnerabilityDB.UpdatedAt != null'; \
    chown -R pentester:pentester /home/pentester/.cache

RUN apt-get install -y wapiti

ARG BROTLI_DEB_VERSION=1.2.0-4.1
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    for pkg in libbrotli1 python3-brotli; do \
        curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors "https://deb.debian.org/debian/pool/main/b/brotli/${pkg}_${BROTLI_DEB_VERSION}_${ARCH}.deb" -o "/tmp/${pkg}.deb"; \
    done; \
    dpkg -i /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    rm -f /tmp/libbrotli1.deb /tmp/python3-brotli.deb; \
    test "$(dpkg-query -W -f='${Version}' libbrotli1)" = "${BROTLI_DEB_VERSION}"; \
    node -e 'const z=require("zlib");z.brotliDecompressSync(z.brotliCompressSync(Buffer.from("ok")))'

ARG OPENGREP_VERSION=1.31.0
ARG OPENGREP_SHA256_X86=dbbe3c2058dbe600c449a8ba22ea79a1643a6660658400090d0323a8d0d31147
ARG OPENGREP_SHA256_AARCH64=2b713a29a00237f85408b83002fc111db5b94c7fa8d263f0a93184a960655d9d
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) OPENGREP_ARCH="x86"; OPENGREP_SHA256="${OPENGREP_SHA256_X86}" ;; \
        aarch64|arm64) OPENGREP_ARCH="aarch64"; OPENGREP_SHA256="${OPENGREP_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_${OPENGREP_ARCH}" -o /tmp/opengrep; \
    echo "${OPENGREP_SHA256}  /tmp/opengrep" | sha256sum -c -; \
    install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    rm -f /tmp/opengrep; \
    opengrep --version

ARG OPENGREP_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa
RUN set -eux; \
    mkdir -p /opt/opengrep-rules; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/${OPENGREP_RULES_REF}" \
        | tar -xz --strip-components=1 -C /opt/opengrep-rules; \
    cd /opt/opengrep-rules; \
    rm -rf .github scripts stats; \
    find . -maxdepth 1 -type f ! -name LICENSE -delete; \
    find . -mindepth 2 -type f \( ! \( -name '*.yaml' -o -name '*.yml' \) -o -name '*.test.yaml' -o -name '*.test.yml' -o -name '.*' \) -delete; \
    grep -rlZ 'license: proprietary' . | xargs -0 -r rm -f; \
    find . -type d -empty -delete; \
    chmod -R a+rX /opt/opengrep-rules

COPY containers/opengrep-rules/ /opt/opengrep-rules/synapse/
RUN chmod -R a+rX /opt/opengrep-rules/synapse && \
    opengrep scan --validate --config /opt/opengrep-rules/synapse

USER pentester

RUN pipx install bandit

RUN npm install -g jshint

USER root

RUN apt-get autoremove -y && \
    apt-get autoclean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    find /usr/share/locale -mindepth 1 -maxdepth 1 -type d \
        ! -name 'en' ! -name 'en_US' ! -name 'C' -exec rm -rf {} + && \
    rm -rf /usr/share/doc/* /usr/share/doc-base/* /usr/share/man/*

ENV PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"
ENV VIRTUAL_ENV="/app/.venv"

WORKDIR /app

ARG CAIDO_VERSION=0.56.0
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then \
        CAIDO_ARCH="x86_64"; \
    elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        CAIDO_ARCH="aarch64"; \
    else \
        echo "Unsupported architecture: $ARCH" && exit 1; \
    fi && \
    wget --tries=5 --waitretry=3 -O caido-cli.tar.gz "https://caido.download/releases/v${CAIDO_VERSION}/caido-cli-v${CAIDO_VERSION}-linux-${CAIDO_ARCH}.tar.gz" && \
    tar -xzf caido-cli.tar.gz && \
    chmod +x caido-cli && \
    rm caido-cli.tar.gz && \
    mv caido-cli /usr/local/bin/

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

RUN mkdir -p /workspace && chown -R pentester:pentester /workspace /app

USER pentester
RUN python3 -m venv /app/.venv && \
    /app/.venv/bin/pip install --no-cache-dir \
        caido-sdk-client \
        requests httpx beautifulsoup4 lxml pyjwt cryptography \
        hypothesis "flask-unsign[wordlist]" websockets aiohttp zstandard && \
    /app/.venv/bin/pip install --no-cache-dir -r /home/pentester/tools/jwt_tool/requirements.txt && \
    printf '%s\n' \
        '#!/bin/bash' \
        'exec /app/.venv/bin/python /home/pentester/tools/jwt_tool/jwt_tool.py "$@"' \
        > /home/pentester/.local/bin/jwt_tool && \
    chmod +x /home/pentester/.local/bin/jwt_tool

COPY --chown=pentester:pentester synapse/tools/proxy/caido_api.py /opt/synapse-python/caido_api.py
COPY --chown=pentester:pentester synapse/runtime/egress_policy.py /opt/synapse-python/egress_policy.py
COPY --chown=pentester:pentester synapse/runtime/egress_gateway.py /opt/synapse-python/egress_gateway.py
ENV PYTHONPATH=/opt/synapse-python

# Persist tool and venv PATH entries inside login shells (`bash -lc`) which source /etc/profile.
RUN echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.bashrc && \
    echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.profile

USER root
ARG EXTRA_STACKS=""
RUN set -eux; \
    if [ -n "${EXTRA_STACKS}" ]; then \
        PKGS=""; \
        for stack in $(printf '%s' "${EXTRA_STACKS}" | tr ',' ' '); do \
            case "${stack}" in \
                java) PKGS="${PKGS} default-jdk-headless maven gradle" ;; \
                ruby) PKGS="${PKGS} ruby-full bundler" ;; \
                php) PKGS="${PKGS} php-cli composer" ;; \
                rust) PKGS="${PKGS} cargo rustc" ;; \
                *) echo "Unknown EXTRA_STACKS entry: ${stack}" >&2; exit 1 ;; \
            esac; \
        done; \
        if [ -n "${PKGS}" ]; then \
            apt-get update && apt-get install -y --no-install-recommends ${PKGS} && rm -rf /var/lib/apt/lists/*; \
        fi; \
    fi
# Kali's npm global config skips lifecycle scripts by default, leaving @ast-grep/cli
# on its JS fallback shim and tree-sitter-cli without its native binary. Finalize
# both here while the build-time /usr/local/bin/curl wrapper is still active.
RUN set -eux; \
    node /home/pentester/.npm-global/lib/node_modules/@ast-grep/cli/postinstall.js; \
    TS_DIR="/home/pentester/.npm-global/lib/node_modules/tree-sitter-cli"; \
    TS_VER="$(jq -r '.version' "${TS_DIR}/package.json")"; \
    case "$(uname -m)" in \
        x86_64) TS_ARCH="x64" ;; \
        aarch64|arm64) TS_ARCH="arm64" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
        "https://github.com/tree-sitter/tree-sitter/releases/download/v${TS_VER}/tree-sitter-linux-${TS_ARCH}.gz" \
        -o /tmp/tree-sitter.gz; \
    gzip -dc /tmp/tree-sitter.gz > /tmp/tree-sitter; \
    install -m 0755 /tmp/tree-sitter /usr/local/bin/tree-sitter; \
    install -m 0755 /tmp/tree-sitter "${TS_DIR}/tree-sitter"; \
    rm -f /tmp/tree-sitter /tmp/tree-sitter.gz; \
    chown -R pentester:pentester /home/pentester/.npm-global /home/pentester/.config /home/pentester/.tree-sitter; \
    SG_OUT="$(/home/pentester/.npm-global/bin/sg --version 2>&1)"; \
    echo "${SG_OUT}"; \
    ! printf '%s\n' "${SG_OUT}" | grep -qi "postinstall"; \
    /usr/local/bin/tree-sitter --version; \
    /home/pentester/.npm-global/bin/tree-sitter --version
RUN set -eux; \
    ! ldd /usr/local/bin/hurl | grep -q "not found"; \
    /usr/local/bin/hurl --version; \
    /usr/local/bin/hurlfmt --version; \
    /home/pentester/go/bin/grpcurl --version; \
    protoc --version; \
    sqlite3 --version; \
    redis-cli --version; \
    psql --version; \
    test -s /usr/share/dirb/wordlists/common.txt; \
    test -s /home/pentester/tools/wordlists/dirb/common.txt; \
    /app/.venv/bin/python -c "import caido_api, egress_policy, egress_gateway, hypothesis, flask_unsign, websockets, aiohttp"
RUN rm -f /usr/local/bin/curl
ENV HOME=/home/pentester
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python
ENV TRIVY_SKIP_VERSION_CHECK=true
ENV TRIVY_DISABLE_TELEMETRY=true
RUN set -eux; \
    mkdir -p /opt/uv-python; \
    uv python install 3.11 3.12; \
    chmod -R a+rX /opt/uv-python; \
    PY312_BIN="$(find /opt/uv-python -maxdepth 3 -path '*3.12*' -name python3.12 -type f | head -n 1)"; \
    test -n "${PY312_BIN}"; \
    ln -sf "${PY312_BIN}" /usr/local/bin/python3-gyp; \
    /usr/local/bin/python3-gyp --version; \
    if [ ! -e /usr/include/node ] && [ -d /usr/include/nodejs ]; then \
        ln -sfn /usr/include/nodejs /usr/include/node; \
    fi; \
    mkdir -p /tmp/gyp-smoke/src; \
    printf '%s\n' \
        '{"targets":[{"target_name":"smoke","sources":["src/smoke.cc"]}]}' \
        > /tmp/gyp-smoke/binding.gyp; \
    printf '%s\n' \
        '#include <node.h>' \
        'namespace {' \
        'void Ping(const v8::FunctionCallbackInfo<v8::Value>& args) {' \
        '  args.GetReturnValue().Set(v8::String::NewFromUtf8Literal(args.GetIsolate(), "ok"));' \
        '}' \
        'void Init(v8::Local<v8::Object> exports) {' \
        '  NODE_SET_METHOD(exports, "ping", Ping);' \
        '}' \
        'NODE_MODULE(NODE_GYP_MODULE_NAME, Init)' \
        '}' \
        > /tmp/gyp-smoke/src/smoke.cc; \
    (cd /tmp/gyp-smoke && /home/pentester/.npm-global/bin/node-gyp rebuild --nodedir=/usr --python=/usr/local/bin/python3-gyp); \
    node -e "const m = require('/tmp/gyp-smoke/build/Release/smoke.node'); if (m.ping() !== 'ok') process.exit(1);"; \
    rm -rf /tmp/gyp-smoke; \
    uv python list --only-installed
ENV npm_config_nodedir=/usr
ENV npm_config_node_gyp=/home/pentester/.npm-global/lib/node_modules/node-gyp/bin/node-gyp.js
ENV npm_config_python=/usr/local/bin/python3-gyp
RUN printf '%s\n' \
        '#!/bin/sh' \
        'if [ -n "${SYNAPSE_EXCLUDED_PATHS_JSON:-}" ]; then' \
        '  /app/.venv/bin/python - "$@" <<'\''PY'\''' \
        'import sys, caido_api' \
        'method = "GET"' \
        'urls = []' \
        'args = sys.argv[1:]' \
        'i = 0' \
        'while i < len(args):' \
        '    a = args[i]' \
        '    if a in ("-X", "--request") and i + 1 < len(args):' \
        '        method = args[i + 1].upper(); i += 2; continue' \
        '    if a.startswith("-X") and len(a) > 2:' \
        '        method = a[2:].upper()' \
        '    elif a.startswith("--request="):' \
        '        method = a.split("=", 1)[1].upper()' \
        '    elif a in ("--url",) and i + 1 < len(args):' \
        '        urls.append(args[i + 1]); i += 2; continue' \
        '    elif a.startswith("--url="):' \
        '        urls.append(a.split("=", 1)[1])' \
        '    elif a in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form") or a.startswith("-d"):' \
        '        if method == "GET": method = "POST"' \
        '    elif a.startswith(("http://", "https://")):' \
        '        urls.append(a)' \
        '    i += 1' \
        'for u in urls:' \
        '    ok, reason = caido_api.check_excluded_path(method, u)' \
        '    if not ok:' \
        '        sys.stderr.write(f"caido-curl blocked by excluded_paths: {reason}\n")' \
        '        sys.exit(77)' \
        'PY' \
        '  rc=$?' \
        '  if [ "$rc" -ne 0 ]; then exit "$rc"; fi' \
        'fi' \
        'exec /usr/bin/curl --proxy http://127.0.0.1:48080 --noproxy "" "$@"' \
        > /usr/local/bin/caido-curl && \
    chmod 0755 /usr/local/bin/caido-curl
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt

# Bake proxy environment, Chromium NSS Root CA trust, remove NOPASSWD sudo, and grant
# OpenShift-style group-0 permissions so zero-privilege Linux UIDs run without sudo.
RUN set -eux; \
    printf '%s\n' \
        'export http_proxy=http://127.0.0.1:48080' \
        'export https_proxy=http://127.0.0.1:48080' \
        'export HTTP_PROXY=http://127.0.0.1:48080' \
        'export HTTPS_PROXY=http://127.0.0.1:48080' \
        'export ALL_PROXY=http://127.0.0.1:48080' \
        'export NO_PROXY=localhost,127.0.0.1' \
        'export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt' \
        'export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt' \
        'export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt' \
        'export TRIVY_CACHE_DIR=/home/pentester/.cache/trivy' \
        'export TRIVY_SKIP_VERSION_CHECK=true' \
        'export TRIVY_DISABLE_TELEMETRY=true' \
        'export UV_PYTHON_INSTALL_DIR=/opt/uv-python' \
        'export npm_config_nodedir=/usr' \
        'export npm_config_node_gyp=/home/pentester/.npm-global/lib/node_modules/node-gyp/bin/node-gyp.js' \
        'export npm_config_python=/usr/local/bin/python3-gyp' \
        > /etc/profile.d/proxy.sh; \
    printf '%s\n' \
        'http_proxy=http://127.0.0.1:48080' \
        'https_proxy=http://127.0.0.1:48080' \
        'HTTP_PROXY=http://127.0.0.1:48080' \
        'HTTPS_PROXY=http://127.0.0.1:48080' \
        'ALL_PROXY=http://127.0.0.1:48080' \
        'NO_PROXY=localhost,127.0.0.1' \
        'REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt' \
        'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt' \
        'NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt' \
        'TRIVY_CACHE_DIR=/home/pentester/.cache/trivy' \
        'TRIVY_SKIP_VERSION_CHECK=true' \
        'TRIVY_DISABLE_TELEMETRY=true' \
        'UV_PYTHON_INSTALL_DIR=/opt/uv-python' \
        'npm_config_nodedir=/usr' \
        'npm_config_node_gyp=/home/pentester/.npm-global/lib/node_modules/node-gyp/bin/node-gyp.js' \
        'npm_config_python=/usr/local/bin/python3-gyp' \
        > /etc/environment; \
    printf '%s\n' \
        'use_proxy=yes' \
        'http_proxy=http://127.0.0.1:48080' \
        'https_proxy=http://127.0.0.1:48080' \
        > /etc/wgetrc; \
    chmod 0644 /etc/profile.d/proxy.sh /etc/environment /etc/wgetrc; \
    grep -qxF ". /etc/profile.d/proxy.sh" /home/pentester/.bashrc || echo ". /etc/profile.d/proxy.sh" >> /home/pentester/.bashrc; \
    grep -qxF ". /etc/profile.d/proxy.sh" /home/pentester/.zshrc 2>/dev/null || echo ". /etc/profile.d/proxy.sh" >> /home/pentester/.zshrc; \
    mkdir -p /home/pentester/.pki/nssdb && chown -R pentester:pentester /home/pentester/.pki; \
    certutil -N -d sql:/home/pentester/.pki/nssdb --empty-password; \
    certutil -A -n "SYNAPSE Testing Root CA" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb; \
    chown -R pentester:pentester /home/pentester/.pki /home/pentester/.bashrc /home/pentester/.zshrc; \
    gpasswd -d pentester sudo >/dev/null 2>&1 || true; \
    sed -i '/^pentester[[:space:]]/d' /etc/sudoers; \
    chgrp -R 0 /home/pentester /app/certs /workspace; \
    chmod -R g=u /home/pentester /app/certs; \
    chmod -R g+rwX /workspace

# Install managed Chromium offline policy, neutralize Debian phone-home hooks
# (/etc/chromium.d/apikeys, /etc/chromium.d/extensions), and install an offline
# flag hook (/etc/chromium.d/synapse-offline) so agent-browser emits zero
# extraneous googleapis/accounts/clients2/duckduckgo background egress blocks.
COPY containers/chromium-offline-policy.json /etc/chromium/policies/managed/synapse-offline.json
RUN set -eux; \
    chmod 0755 /etc/chromium /etc/chromium/policies /etc/chromium/policies/managed; \
    chmod 0644 /etc/chromium/policies/managed/synapse-offline.json; \
    jq -e . /etc/chromium/policies/managed/synapse-offline.json >/dev/null; \
    for hook in /etc/chromium.d/apikeys /etc/chromium.d/extensions; do \
        if [ -f "$hook" ]; then \
            printf '# Disabled by SYNAPSE sandbox image build\n' > "$hook"; \
            chmod 0644 "$hook"; \
        fi; \
    done; \
    mkdir -p /etc/chromium.d; \
    printf '%s\n' \
        '# Suppress Chromium background component-updater and Gaia profile calls in sandbox' \
        'export CHROMIUM_FLAGS="$CHROMIUM_FLAGS --proxy-bypass-list=<-loopback> --disable-dev-shm-usage --disable-component-update --disable-component-extensions-with-background-pages --disable-extensions --component-updater=url-source=http://127.0.0.1:1/update --gaia-url=http://127.0.0.1:1 --disable-features=AutofillServerCommunication,OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,NetworkTimeServiceQuerying,CertificateTransparencyComponentUpdater,Translate,PasswordLeakDetection"' \
        > /etc/chromium.d/synapse-offline; \
    chmod 0644 /etc/chromium.d/synapse-offline; \
    sh -n /etc/chromium.d/synapse-offline

COPY containers/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

USER pentester
WORKDIR /workspace

ENTRYPOINT ["docker-entrypoint.sh"]
