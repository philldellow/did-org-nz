FROM node:24.22.3-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530 AS dependencies
WORKDIR /app
ENV NODE_ENV=production NODE_OPTIONS=--max-old-space-size=96
COPY package.json pnpm-lock.yaml ./
RUN corepack enable && corepack prepare pnpm@11.25.0 --activate && pnpm install --prod --frozen-lockfile --ignore-scripts && corepack cache clean
COPY src ./src
COPY public ./public
COPY scripts ./scripts
FROM node:24.22.3-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* /usr/local/lib/node_modules /root/.cache /root/.local && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
WORKDIR /app
ENV NODE_ENV=production NODE_OPTIONS=--max-old-space-size=96 LANG=C.UTF-8
COPY --from=dependencies /app /app
COPY LICENSE THIRD_PARTY_NOTICES.md /app/
USER node
CMD ["node","src/service.mjs","issuer"]
