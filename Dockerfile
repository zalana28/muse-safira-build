
syntax=docker/dockerfile:1

FROM node:24-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
RUN mkdir -p data
ENV NODE_ENV=production PORT=3000 SQLITE_PATH=/app/data/safira-tasks.db
EXPOSE 3000
USER node
CMD ["node", "src/server.js"]