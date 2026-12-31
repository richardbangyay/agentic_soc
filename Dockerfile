FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY aegis ./aegis
RUN pip install --no-cache-dir . && useradd -r -u 10001 aegis && mkdir /data && chown aegis /data
COPY detections ./detections
COPY lab ./lab
USER aegis
ENV AEGIS_DB=/data/aegis.db
EXPOSE 8080
# Which code this image was built from. Last, so a new version doesn't rebuild the layers above.
ARG AEGIS_BUILD_VERSION=unknown
ENV AEGIS_BUILD_VERSION=$AEGIS_BUILD_VERSION
CMD ["aegis", "serve", "--host", "0.0.0.0", "--port", "8080"]
