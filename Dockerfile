# credential-verifying-service. Choose the config with VERIFIER_CONFIG (default config/verifier.yaml),
# e.g. config/verifier.utopia.yaml for verify.utopia-world.dev.
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production PORT=8080
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY config ./config
COPY schemas ./schemas
USER node
EXPOSE 8080
CMD ["node", "dist/server.js"]
