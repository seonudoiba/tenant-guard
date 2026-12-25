FROM node:22-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --silent --no-audit --no-fund
COPY app.mjs ./
USER node
EXPOSE 8080
CMD ["node", "app.mjs"]
