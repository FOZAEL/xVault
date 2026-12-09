# syntax=docker/dockerfile:1
# Build context: repository root.
FROM node:24-alpine AS build
WORKDIR /src
RUN for i in 1 2 3 4 5; do npm install -g --fetch-timeout=600000 pnpm@11.16.0 && break; sleep 5; done && pnpm --version
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml turbo.json ./
COPY packages/crypto/package.json packages/crypto/
COPY apps/web/package.json apps/web/
RUN --mount=type=cache,target=/root/.local/share/pnpm/store for i in 1 2 3; do pnpm install --frozen-lockfile --fetch-timeout 600000 && break; sleep 5; done && test -d node_modules
COPY packages/crypto packages/crypto
COPY apps/web apps/web
COPY testvectors testvectors
RUN pnpm --filter @xvault/crypto build && pnpm --filter @xvault/web build

FROM nginxinc/nginx-unprivileged:1.29-alpine
COPY apps/web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/apps/web/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=4s CMD wget -qO- http://127.0.0.1:8080/nginx-health || exit 1
