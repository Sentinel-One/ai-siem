#!/usr/bin/env bash
#
# Build (and optionally push) the SentinelOne SecOps MCP image.
#
# Usage:
#   docker/build.sh                   # local single-arch build, tag secops-mcps:<version>
#   PUSH=true docker/build.sh         # multi-arch build + push to Docker Hub
#   TAG=dev docker/build.sh           # override tag
#   PLATFORM=linux/amd64 docker/build.sh   # local build for another platform (emulated)
#   PYTHON_IMAGE=<ref@digest> NODE_IMAGE=<ref@digest> docker/build.sh  # override the base pins
#
# In an ai-siem checkout run mcp/docker/build.sh; it finds the folders itself.
#
# One image: s1-secops-mcp, COPYed from this working tree with the skills, on Chainguard
# Python with the Node 24 runtime copied in. It runs the server on stdio by default and over
# MCP Streamable HTTP with the `serve` command. Purple AI, VirusTotal and Shodan are built-in
# tools of that server. The image has no shell, no package manager and no npm.
#
set -euo pipefail

# s1-secops-mcp is COPY'd from this working tree, so its "pin" is whatever
# commit you are building. S1_MCP_VERSION below is therefore a LABEL, not an
# install target: keep it equal to the version in s1-secops-mcp/package.json so
# the image label does not lie about what it carries.
S1_MCP_VERSION="${S1_MCP_VERSION:-1.7.11}"

# ── Base images ──────────────────────────────────────────────────────────────
# Both pinned by index digest so a rebuild cannot silently pick up different bytes.
# Chainguard Python is the runtime base (no shell, no package manager, packages patched
# ahead of Debian's); the Node 24 runtime is copied in from distroless Node, and the
# image's setup step asserts Node 24. To move to newer builds:
#   docker buildx imagetools inspect cgr.dev/chainguard/python:latest
#   docker buildx imagetools inspect gcr.io/distroless/nodejs24-debian13:latest
# copy each index digest here and into any release pipeline that keeps its own copy.
PYTHON_IMAGE="${PYTHON_IMAGE:-cgr.dev/chainguard/python@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f}"
NODE_IMAGE="${NODE_IMAGE:-gcr.io/distroless/nodejs24-debian13@sha256:51e7a46572a894c9c7be64145d557fc3f9ae167d52b86aa9dcf8daea99d06e55}"

case "${PYTHON_IMAGE}" in
  cgr.dev/chainguard/python*@sha256:*) ;;
  *) echo "error: PYTHON_IMAGE must be cgr.dev/chainguard/python pinned by digest, got '${PYTHON_IMAGE}'." >&2; exit 1 ;;
esac
case "${NODE_IMAGE}" in
  gcr.io/distroless/nodejs24-*@sha256:*) ;;
  *) echo "error: NODE_IMAGE must be gcr.io/distroless/nodejs24-* pinned by digest, got '${NODE_IMAGE}'." >&2; exit 1 ;;
esac

# ── Image version ────────────────────────────────────────────────────────────
# The version of THIS image. Its own counter: bump it when anything that changes
# the image bytes changes, which is the server source, the Dockerfile, the
# dispatcher, the bundled CLAUDE.md, or the base image pin.
#
# TWO RULES, both enforced in CI: it must strictly increase, and a published
# value is never reused. Rationale and the incident behind it: docker/README.md.
#
# Because the number does not encode what is inside, verify rather than infer:
#   docker run --rm <image> versions
# (That replaces the old `--entrypoint npm <image> ls -g --depth=0`. There is
# no npm in the image any more, so that command now fails with "not found".)
IMAGE_VERSION="${IMAGE_VERSION:-1.7.11}"

# ── Image identity ───────────────────────────────────────────────────────────
REGISTRY="${REGISTRY:-docker.io/sentinelone}"
IMAGE_NAME="${IMAGE_NAME:-secops-mcps}"
TAG="${TAG:-${IMAGE_VERSION}}"

# ── Build options ────────────────────────────────────────────────────────────
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
PUSH="${PUSH:-false}"

# ── Setup ────────────────────────────────────────────────────────────────────
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# The same build runs from this repository and from the public ai-siem repository, which
# keeps the files in other folders (mcp/docker/, mcp/s1-secops-mcp/, plugins/s1-secops-skills/).
if [ -f docker/Dockerfile ] && [ -d s1-secops-skills-plugin ]; then
  DOCKER_DIR=docker; MCP_DIR=s1-secops-mcp; SKILLS_DIR=.; PLUGIN_DIR=.
elif [ -f mcp/docker/Dockerfile ] && [ -d plugins/s1-secops-skills ]; then
  DOCKER_DIR=mcp/docker; MCP_DIR=mcp/s1-secops-mcp; SKILLS_DIR=plugins/s1-secops-skills/skills; PLUGIN_DIR=plugins/s1-secops-skills
else
  echo "build.sh: found neither docker/Dockerfile nor mcp/docker/Dockerfile under $REPO_ROOT" >&2
  exit 1
fi

BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VCS_REF="$(git rev-parse --short HEAD)"

echo "Image:         ${REGISTRY}/${IMAGE_NAME}:${TAG}"
echo "Image version: ${IMAGE_VERSION}"
echo "Platforms:     ${PLATFORMS}"
echo "Server:        s1-secops-mcp, local source @ ${VCS_REF} (labelled ${S1_MCP_VERSION}); no npm registry"
echo "Base images:   ${PYTHON_IMAGE}
               ${NODE_IMAGE} (Node runtime)"
echo "Build date: ${BUILD_DATE}"
echo "VCS ref:    ${VCS_REF}"
echo

# Ensure the buildx builder exists (idempotent).
#
# `--driver-opt network=host` is required, not cosmetic. The docker-container
# driver runs BuildKit in its own network namespace with its own resolver, and
# on a machine behind a split-horizon or proxied DNS (a corporate VPN, for
# instance) that resolver cannot see the names the host can. The failure is
# well disguised: pulling the base image or its metadata fails with a resolver
# error that reads as a broken image reference or registry outage rather
# than as DNS. Sharing the host network namespace makes the builder resolve
# exactly what the host resolves.
#
# This does not affect the default `docker` driver used for plain `docker
# build`, which is why single-arch builds can succeed on a machine where this
# multi-arch path fails.
BUILDER_NAME="s1-mcps-builder"
if ! docker buildx inspect "$BUILDER_NAME" >/dev/null 2>&1; then
  docker buildx create --name "$BUILDER_NAME" \
    --driver docker-container --driver-opt network=host --use >/dev/null
else
  docker buildx use "$BUILDER_NAME" >/dev/null
fi

COMMON_ARGS=(
  --build-arg "IMAGE_VERSION=${IMAGE_VERSION}"
  --build-arg "BUILD_DATE=${BUILD_DATE}"
  --build-arg "VCS_REF=${VCS_REF}"
  # Build attestations (1.5.5): SLSA provenance and an SPDX SBOM, attached to
  # the pushed index as one attestation manifest per platform (Docker Hub lists
  # it as "unknown/unknown"; pulls ignore it). mode=max records every
  # --build-arg above in the provenance, which is public: never pass a secret
  # as a build-arg, use --secret instead.
)
# Attestations go with a pushed image only. A local build loads the image into Docker, and Docker's
# classic image store refuses one that carries them ("does not currently support exporting
# manifest lists").
if [ "${PUSH}" = "true" ]; then COMMON_ARGS+=(--provenance=mode=max --sbom=true)
else COMMON_ARGS+=(--provenance=false --sbom=false); fi

build_one() {
  local ref="$1"; shift
  echo "==> ${ref}"
  if [ "${PUSH}" = "true" ]; then
    docker buildx build "${COMMON_ARGS[@]}" "$@" --tag "${ref}" --platform "${PLATFORMS}" --push .
  else
    docker buildx build "${COMMON_ARGS[@]}" "$@" ${PLATFORM:+--platform "$PLATFORM"} --tag "${ref}" --load .
  fi
}

REF="${REGISTRY}/${IMAGE_NAME}:${TAG}"
build_one "${REF}" --file "${DOCKER_DIR}/Dockerfile" \
  --build-arg "MCP_DIR=${MCP_DIR}" --build-arg "DOCKER_DIR=${DOCKER_DIR}" \
  --build-arg "SKILLS_DIR=${SKILLS_DIR}" --build-arg "PLUGIN_DIR=${PLUGIN_DIR}" \
  --build-arg "S1_MCP_VERSION=${S1_MCP_VERSION}" \
  --build-arg "PYTHON_IMAGE=${PYTHON_IMAGE}" --build-arg "NODE_IMAGE=${NODE_IMAGE}"

if [ "${PUSH}" != "true" ]; then
  echo
  echo "Smoke test:  ${DOCKER_DIR}/smoke-test.sh ${REF}"
  echo "  docker run -i --rm ${REF} help"
  echo "  docker run --rm -p 127.0.0.1:8080:8080 -e MCP_AUTH=none -e MCP_HOST=0.0.0.0 ${REF} serve   # then GET http://127.0.0.1:8080/healthz"
fi
