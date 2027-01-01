# syntax=docker/dockerfile:1.7
#
# SentinelOne SecOps MCP: one image, one server, two ways to run it.
#
#   docker run -i --rm <image>             the MCP server on stdio (what the host launcher runs)
#   docker run --rm -p 8080:8080 <image> serve
#                                          the same server over MCP Streamable HTTP, for remote
#                                          clients (Copilot Studio, GitHub Copilot, Amazon Quick)
#   docker run --rm <image> versions|notices|help
#
# Build from the repository root:
#   docker build -f docker/Dockerfile -t secops-mcps:local .
# From a Sentinel-One/ai-siem checkout, build from its root with:
#   docker build -f mcp/docker/Dockerfile \
#     --build-arg MCP_DIR=mcp/s1-secops-mcp --build-arg DOCKER_DIR=mcp/docker \
#     --build-arg PLUGIN_DIR=plugins/s1-secops-skills --build-arg SKILLS_DIR=plugins/s1-secops-skills/skills .
#
# Chainguard Python (no shell, no package manager) with the Node 24 runtime copied in from
# distroless Node, both pinned by digest (docker/build.sh owns the values). Python runs the
# skills' offline helper scripts in a sandbox (skill_script_run). The image runs as `nonroot`
# (65532). Over HTTP, TLS terminates in front of the container (a cloud load balancer or ingress,
# a reverse proxy, or a dev tunnel); the container listens on plain HTTP 8080.
#
# Layout:
#   /app/s1-secops-mcp/                    the server (stdio and HTTP front ends)
#   /app/<skill>/                          the skills: scripts and the reference data they read
#   /app/soc-context.md                    default SOC analyst persona
#   /usr/local/lib/s1-secops/entry.mjs     dispatcher: s1-secops-mcp | serve | versions | notices | help
#   /etc/sentinelone/versions.json         what is inside this image
#   /usr/share/doc/secops-mcps/            license and third-party notices

ARG NODE_IMAGE=gcr.io/distroless/nodejs24-debian13@sha256:51e7a46572a894c9c7be64145d557fc3f9ae167d52b86aa9dcf8daea99d06e55
ARG PYTHON_IMAGE=cgr.dev/chainguard/python@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f

FROM ${NODE_IMAGE} AS node

FROM ${PYTHON_IMAGE} AS default
# Where the server, the dispatcher and the skills sit in the build context. The defaults are this
# repository's layout; the ai-siem layout is shown at the top of this file.
ARG MCP_DIR=s1-secops-mcp
ARG DOCKER_DIR=docker
ARG SKILLS_DIR=.
ARG PLUGIN_DIR=.
# IMAGE_VERSION is the version of this image, S1_MCP_VERSION the version of the server in it.
ARG IMAGE_VERSION
ARG S1_MCP_VERSION
ARG BUILD_DATE
ARG VCS_REF=unknown
ARG NODE_IMAGE
ARG PYTHON_IMAGE
LABEL org.opencontainers.image.title="SentinelOne SecOps MCP" \
      org.opencontainers.image.description="s1-secops-mcp over stdio or MCP Streamable HTTP, with the skills' offline scripts; read-only by default, no shell, no npm" \
      org.opencontainers.image.source="https://github.com/Sentinel-One/ai-siem" \
      org.opencontainers.image.documentation="https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/docker.md" \
      org.opencontainers.image.licenses="AGPL-3.0" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/python"

COPY --from=node /nodejs /nodejs

# The server, the skills (tests and evals are left out by the .dockerignore) and the dispatcher.
# Modes are set explicitly: a checkout can carry 0600 files the nonroot user could not read.
COPY --chmod=0755 ${MCP_DIR}/package.json            /app/s1-secops-mcp/package.json
COPY --chmod=0755 ${MCP_DIR}/index.js                /app/s1-secops-mcp/index.js
COPY --chmod=0755 ${MCP_DIR}/lib/                    /app/s1-secops-mcp/lib/
COPY --chmod=0755 ${MCP_DIR}/tools/                  /app/s1-secops-mcp/tools/
COPY --chmod=0755 ${MCP_DIR}/http/                   /app/s1-secops-mcp/http/
COPY --chmod=0755 ${MCP_DIR}/python/                 /app/s1-secops-mcp/python/
COPY --chmod=0644 ${MCP_DIR}/script-allowlist.json   /app/s1-secops-mcp/script-allowlist.json
COPY --chmod=0755 ${SKILLS_DIR}/detection-lab/       /app/detection-lab/
COPY --chmod=0755 ${SKILLS_DIR}/hyperautomation/     /app/hyperautomation/
COPY --chmod=0755 ${SKILLS_DIR}/mgmt-console-api/    /app/mgmt-console-api/
COPY --chmod=0755 ${SKILLS_DIR}/powerquery/          /app/powerquery/
COPY --chmod=0755 ${SKILLS_DIR}/sdl-api/             /app/sdl-api/
COPY --chmod=0755 ${SKILLS_DIR}/sdl-dashboard/       /app/sdl-dashboard/
COPY --chmod=0755 ${SKILLS_DIR}/sdl-log-parser/      /app/sdl-log-parser/
COPY --chmod=0755 ${SKILLS_DIR}/sdl-solutions/       /app/sdl-solutions/
COPY --chmod=0755 ${SKILLS_DIR}/soc-investigator/    /app/soc-investigator/
COPY --chmod=0755 ${SKILLS_DIR}/threat-hunter/       /app/threat-hunter/
COPY --chmod=0644 ${PLUGIN_DIR}/CLAUDE.md            /app/soc-context.md
COPY --chmod=0644 LICENSE                            /usr/share/doc/secops-mcps/LICENSE
COPY --chmod=0644 ${PLUGIN_DIR}/THIRD_PARTY_NOTICES.md /usr/share/doc/secops-mcps/THIRD_PARTY_NOTICES.md
COPY --chmod=0755 ${DOCKER_DIR}/container-entry.mjs  /usr/local/lib/s1-secops/entry.mjs

# Defaults for both modes. Credentials are never baked in: the host launcher passes them over
# stdin (stdio), and the HTTP deployments pass environment variables (the cloud kits map a secret
# store to them) or a mounted secrets file. MCP_HOST and MCP_PORT are read only by `serve`.
ENV S1_KEYCHAIN=off \
    S1_IN_CONTAINER=1 \
    S1_READ_ONLY=true \
    S1_CLAUDE_MD_PATH=/app/soc-context.md \
    S1_SKILLS_DIR=/app \
    S1_PYTHON=/usr/bin/python3 \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8080 \
    NODE_ENV=production

# Build-time checks: write versions.json, assert Node 24 and the server version, prove crypto, TLS
# and zlib work, load every server module, and run one skill script in the sandbox.
# The base image runs as nonroot; setup writes /etc/sentinelone and sets modes, so it runs as root.
# The checks then run as the runtime user, the way the server runs.
USER 0:0
RUN ["/nodejs/bin/node", "/usr/local/lib/s1-secops/entry.mjs", "__image_setup"]
USER 65532:65532
ENV HOME=/home/nonroot
RUN ["/nodejs/bin/node", "/usr/local/lib/s1-secops/entry.mjs", "__image_verify"]

EXPOSE 8080
ENTRYPOINT ["/nodejs/bin/node", "/usr/local/lib/s1-secops/entry.mjs"]
CMD ["s1-secops-mcp"]
