FROM node:22-slim
WORKDIR /t
RUN npm install --silent --no-audit --no-fund mysql2@3 >/dev/null
COPY node-mysql2/check.mjs /t/
CMD ["node", "/t/check.mjs"]
