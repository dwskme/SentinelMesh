FROM node:22-alpine
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10 --activate
COPY package.json tsconfig.json ./
RUN pnpm install
COPY src/ ./src/
EXPOSE 3000
CMD ["pnpm", "dev"]
