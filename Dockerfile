FROM node:24-slim
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY samples ./samples
COPY target-qnx8 ./target-qnx8
COPY public ./public
ENV PORT=8080
EXPOSE 8080
CMD ["node", "src/server.mjs"]
