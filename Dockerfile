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

# Mounted Windows folders are owned by another uid; let git read them
RUN git config --system --add safe.directory '*'

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .

RUN useradd -m -u 10001 scanner && mkdir -p /reports /work /data && chown scanner /reports /work /data
USER scanner

ENV REPOS_ROOT=/repos REPORTS_DIR=/reports WORK_DIR=/work DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "app.py"]
