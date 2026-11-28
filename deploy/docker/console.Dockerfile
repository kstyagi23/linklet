FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/console/package.json apps/console/package.json
COPY apps/connect/package.json apps/connect/package.json
COPY packages/ui/package.json packages/ui/package.json
RUN npm ci
COPY apps/console apps/console
COPY apps/connect apps/connect
COPY packages/ui packages/ui
COPY tsconfig.json vitest.config.ts ./
ARG VITE_CONTROL_PLANE_URL=/
ENV VITE_CONTROL_PLANE_URL=$VITE_CONTROL_PLANE_URL
RUN npm run build --workspace apps/console

FROM nginx:1.27-alpine
COPY deploy/docker/console.nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/apps/console/dist /usr/share/nginx/html
EXPOSE 80
