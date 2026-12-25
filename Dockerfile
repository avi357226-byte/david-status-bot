FROM node:20-alpine
# git is required at install time: @whiskeysockets/baileys depends on
# libsignal via a git URL (git+https://github.com/whiskeysockets/libsignal-node.git),
# and node:alpine ships without git, so npm install fails with a git enoent error.
# python3/make/g++ cover any native module builds during install.
RUN apk add --no-cache git python3 make g++
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY server.js ./
ENV NODE_ENV=production
ENV PORT=8080
ENV DATA_DIR=/data
VOLUME /data
EXPOSE 8080
CMD ["node", "server.js"]
