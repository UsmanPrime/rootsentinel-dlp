# The official Redis 7.4 image, pinned by digest. Primary and replica run the same image and settings.
# Mount /etc/rootsentinel with cert.pem, key.pem, ca.pem, users.acl and replication.conf. A replica adds --replicaof <host> 6379.
FROM redis@sha256:19f8c410eb398a34e767a57c9fd37cb9fb6e8c7b34439db8e8b856d861c10669
COPY docker/enterprise-redis.conf /usr/local/etc/redis.conf
CMD ["redis-server", "/usr/local/etc/redis.conf"]
