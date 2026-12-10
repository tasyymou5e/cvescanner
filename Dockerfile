FROM python:3.12-slim

ARG OSV_VERSION=2.7.1
ARG GITLEAKS_VERSION=8.30.1
ARG TARGETARCH=amd64

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*

# OSV-Scanner + Gitleaks release binaries, verified against published checksums
RUN set -eux; \
    case "$TARGETARCH" in amd64) GL_ARCH=x64 ;; arm64) GL_ARCH=arm64 ;; *) echo "unsupported arch $TARGETARCH"; exit 1 ;; esac; \
    cd /tmp; \
    OSV_FILE="osv-scanner_linux_${TARGETARCH}"; \
    curl -fsSLO "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/${OSV_FILE}"; \
    curl -fsSLO "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_SHA256SUMS"; \
    grep " ${OSV_FILE}\$" osv-scanner_SHA256SUMS | sha256sum -c -; \
    install -m 0755 "$OSV_FILE" /usr/local/bin/osv-scanner; \
    GL_FILE="gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz"; \
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GL_FILE}"; \
    curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    grep " ${GL_FILE}\$" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "$GL_FILE" gitleaks; \
    install -m 0755 gitleaks /usr/local/bin/gitleaks; \
    rm -rf /tmp/*; \
    osv-scanner --version; gitleaks version

# Trivy: SHA-256 pinned here; tarball + .sigstore.json were signature-verified out of band (see README "Trivy")
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
RUN set -eux; \
    case "$TRIVY_VERSION" in 0.69.4|0.69.5|0.69.6) echo "refusing compromised Trivy $TRIVY_VERSION"; exit 1 ;; esac; \
    if [ "$(printf '%s\n%s\n' 0.72.0 "$TRIVY_VERSION" | sort -V | head -n1)" != "0.72.0" ]; then \
        echo "refusing Trivy $TRIVY_VERSION (< 0.72.0)"; exit 1; \
    fi; \
    case "$TARGETARCH" in \
        amd64) T_ARCH=Linux-64bit; T_SHA="$TRIVY_SHA256_AMD64" ;; \
        arm64) T_ARCH=Linux-ARM64; T_SHA="$TRIVY_SHA256_ARM64" ;; \
        *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    cd /tmp; \
    T_FILE="trivy_${TRIVY_VERSION}_${T_ARCH}.tar.gz"; \
    curl --proto '=https' --tlsv1.2 -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${T_FILE}"; \
    echo "${T_SHA}  ${T_FILE}" | sha256sum -c -; \
    tar -xzf "$T_FILE" trivy; \
    install -m 0755 trivy /usr/local/bin/trivy; \
    rm -rf /tmp/*; \
    trivy --version

# Mounted Windows folders are owned by another uid; let git read them
RUN git config --system --add safe.directory '*'

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .

RUN useradd -m -u 10001 scanner && mkdir -p /reports /work /data && chown scanner /reports /work /data
USER scanner

ENV REPOS_ROOT=/repos REPORTS_DIR=/reports WORK_DIR=/work DATA_DIR=/data PYTHONUNBUFFERED=1 \
    TRIVY_CACHE_DIR=/data/trivy TRIVY_NO_PROGRESS=true TRIVY_SKIP_CHECK_UPDATE=true TRIVY_DISABLE_TELEMETRY=true
EXPOSE 8080
CMD ["python", "app.py"]
