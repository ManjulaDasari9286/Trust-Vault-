FROM node:24-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY migrations ./migrations
COPY public ./public
COPY scripts ./scripts
COPY src ./src

ENV NODE_ENV=production
ENV PORT=3000
ENV TRUST_PROXY=true
ENV COOKIE_SECURE=true
ENV STORAGE_DRIVER=database

EXPOSE 3000

CMD ["sh", "-c", "node scripts/migrate.js && node src/server.js"]
