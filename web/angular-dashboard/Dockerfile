FROM node:20 AS build
WORKDIR /app
COPY package.json ./
RUN npm install -g @angular/cli@17.3.10
RUN npm install
COPY . .
RUN npm run build

FROM nginx:1.25.5-alpine
COPY --from=build /app/dist/secops-dashboard /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80