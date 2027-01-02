FROM oven/bun:1.4.5 AS builder
WORKDIR /app

COPY package.json bun.lock turbo.json ./
COPY packages ./packages
COPY apps/web ./apps/web

RUN bun install --frozen-lockfile --ignore-scripts
ARG VITE_API_URL
ENV VITE_API_URL=$VITE_API_URL
RUN bun run --cwd apps/web build

FROM nginx:1.27-alpine AS runtime
COPY --from=builder /app/apps/web/build /usr/share/nginx/html
RUN printf 'server {\n  listen 80;\n  server_name _;\n  root /usr/share/nginx/html;\n  index index.html;\n  location / {\n    try_files $uri $uri/ /index.html;\n  }\n}\n' > /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
