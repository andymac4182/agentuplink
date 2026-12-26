# A cloud machine that runs T3 Code.  The build folder has to hold:
#   t3/                a Linux build of T3 Code from our fork, unpacked
#   tunnel-exit-node   the connector, from this repository
#   *.mjs              this folder's
# See docs/cloud-machines.md.
FROM node:24-trixie AS machine

COPY t3 /opt/t3
COPY tunnel-exit-node /usr/local/bin/tunnel-exit-node
COPY start.mjs access.mjs setup.mjs /opt/agentuplink/
RUN ln -s /opt/t3/t3 /usr/local/bin/t3 && install -d -o node -g node /workspace /etc/claude-code \
  && chmod 755 /opt/agentuplink/access.mjs \
  && useradd --create-home --shell /bin/bash --groups node setup && chmod 700 /home/node /home/setup \
  && git config --file /home/setup/.gitconfig safe.directory '*' && chown setup: /home/setup/.gitconfig \
  && git config --system credential.helper /opt/agentuplink/access.mjs \
  && git config --system credential.useHttpPath true

# `setup` runs what a repository wants on a new machine, and reads nothing of `node`.
# The agents' user.  The manager's look for unsaved work runs as the same one.
USER node
WORKDIR /workspace
ENV T3CODE_NO_BROWSER=1
CMD ["node", "/opt/agentuplink/start.mjs"]

# With the agents, of a version that no machine changes by itself.
FROM machine
ARG CLAUDE_CODE=2.1.352
USER root
RUN npm install --global --no-audit --no-fund "@anthropic-ai/claude-code@$CLAUDE_CODE"
USER node
