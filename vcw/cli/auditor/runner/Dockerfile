# The workstation `vcw run` gives the agent under test: a plain Linux box with Python, git, the Docker CLI and the
# two agent tools at fixed versions. Its Docker daemon is a separate container (vcw/cli/auditor/sandbox.py).
FROM docker:27-cli AS dockercli
FROM node:22-bookworm
ARG CLAUDE_CODE_VERSION
ARG CODEX_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-requests python3-pip \
        python3-venv git curl jq ca-certificates && rm -rf /var/lib/apt/lists/* \
        && npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" "@openai/codex@${CODEX_VERSION}"
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
USER node
WORKDIR /work
