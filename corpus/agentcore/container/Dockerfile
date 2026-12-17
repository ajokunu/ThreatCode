# The image the corpus synthesis runs in. It holds tools only: Node.js, Python, the
# AWS CDK CLI, pnpm, Terraform and uv. No sample code, no credentials and no AWS configuration
# are part of it. Build it with `python corpus/agentcore/corpus_synthesize.py build`.
#
# Every tool is pinned. To move a pin, change it here and rebuild; the image id that
# produced an output is recorded with that output.
FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee

ARG TARGETARCH
ARG TERRAFORM_VERSION=1.17.2
ARG TERRAFORM_SHA256_ARM64=858e08c181a76b6b223e8c767a8e983922eebe2d062db949a2de66ce040c368c
ARG TERRAFORM_SHA256_AMD64=e6f16b2f0b137ee5729caa8c4e79a3bae4ee261acd198a1fcfa8584a6296605b
ARG AWS_CDK_VERSION=2.1149.0
ARG UV_VERSION=0.13.9
ARG PNPM_VERSION=12.21.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git iptables python3 python3-pip python3-venv unzip util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "${TARGETARCH}" in \
        arm64) sum="${TERRAFORM_SHA256_ARM64}" ;; \
        amd64) sum="${TERRAFORM_SHA256_AMD64}" ;; \
        *) echo "no Terraform checksum is pinned for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    zip="terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSL -o "/tmp/${zip}" "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/${zip}"; \
    echo "${sum}  /tmp/${zip}" | sha256sum -c -; \
    unzip -q "/tmp/${zip}" terraform -d /usr/local/bin; \
    rm "/tmp/${zip}"; \
    terraform version

RUN npm install --global --no-audit --no-fund "aws-cdk@${AWS_CDK_VERSION}" "pnpm@${PNPM_VERSION}" \
    && npm cache clean --force \
    && cdk --version \
    && pnpm --version

RUN pip install --no-cache-dir --break-system-packages "uv==${UV_VERSION}" && uv --version

# The account every sample-controlled process runs as, and the directories the runner
# mounts over. /work is owned by that account so that an empty named volume mounted
# there is writable by it.
RUN groupadd --gid 10001 sample \
    && useradd --uid 10001 --gid 10001 --home-dir /work/home --no-create-home --shell /usr/sbin/nologin sample \
    && mkdir -p /work /out /sample /opt/threatcode-corpus \
    && chown 10001:10001 /work /out

COPY entry.sh unit_driver.py /opt/threatcode-corpus/
COPY docker-stub.sh /opt/threatcode-corpus/no-docker/docker
RUN chmod 0555 /opt/threatcode-corpus/entry.sh /opt/threatcode-corpus/unit_driver.py \
        /opt/threatcode-corpus/no-docker/docker

WORKDIR /work
USER 10001:10001
ENTRYPOINT []
CMD ["python3", "/opt/threatcode-corpus/unit_driver.py", "--help"]
