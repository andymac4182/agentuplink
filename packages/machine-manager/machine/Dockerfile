# A cloud machine that runs T3 Code.  The build folder has to hold:
#   t3/                a Linux build of T3 Code from our fork, unpacked
#   tunnel-exit-node   the connector, from this repository
#   *.mjs              this folder's
# See docs/cloud-machines.md.
FROM node:24-trixie

COPY t3 /opt/t3
COPY tunnel-exit-node /usr/local/bin/tunnel-exit-node
COPY start.mjs git-access.mjs /opt/agentuplink/
RUN ln -s /opt/t3/t3 /usr/local/bin/t3 && install -d -o node -g node /workspace \
  && chmod 755 /opt/agentuplink/git-access.mjs \
  && git config --system credential.helper /opt/agentuplink/git-access.mjs \
  && git config --system credential.useHttpPath true

# The agents' user.  The manager's look for unsaved work runs as the same one.
USER node
WORKDIR /workspace
ENV T3CODE_NO_BROWSER=1
CMD ["node", "/opt/agentuplink/start.mjs"]
