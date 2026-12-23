FROM node:24-bookworm-slim

WORKDIR /app
COPY --chown=node:node . ./
# Record what this image runs, so Canary can report a file changed after the image was built.
RUN node scripts/release-manifest.js . && chown node:node release-manifest.json
RUN install -d -o node -g node /data

ENV HOST=0.0.0.0 PORT=3000 CANARY_DB=/data/canary.sqlite
USER node
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + process.env.PORT + '/healthz', { signal: AbortSignal.timeout(2500) }).then(r => { if (!r.ok) process.exitCode = 1 }, () => { process.exitCode = 1 })"]
ENTRYPOINT ["node", "src/server.js"]
