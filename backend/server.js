require('dotenv').config();
const dns = require('node:dns');

dns.setServers(['8.8.8.8', '1.1.1.1']);
const Redis = require('ioredis');
const { validateEnvironment } = require('./config/security');
const { connectDatabase, disconnectDatabase } = require('./config/database');
const { initializeDummyHash } = require('./services/passwordService');
const { createApp } = require('./app');

const PORT = Number(process.env.PORT || 5000);

async function createOptionalRedisClient() {
  if (!process.env.REDIS_URL) {
    return null;
  }

  const client = new Redis(process.env.REDIS_URL, {
    maxRetriesPerRequest: 2,
    enableReadyCheck: true,
    lazyConnect: true,
  });

  client.on('error', (err) => {
    console.error('[SecureHub Redis Error]', err.message);
  });

  await client.connect();
  return client;
}

async function startServer() {
  validateEnvironment();
  await connectDatabase(process.env.MONGODB_URI);
  await initializeDummyHash();

  const redisClient = await createOptionalRedisClient();
  const { app } = createApp({ redisClient });

  const server = app.listen(PORT, () => {
    console.log(
      `SecureHub backend running on port ${PORT} (${process.env.NODE_ENV || 'development'})`
    );
  });

  const shutdown = async (signal) => {
    console.log(`Received ${signal}. Shutting down gracefully...`);
    server.close(async () => {
      if (redisClient) {
        await redisClient.quit().catch(() => {});
      }
      await disconnectDatabase();
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

startServer().catch((err) => {
  console.error('[SecureHub Startup Error]', {
    name: err.name,
    message: err.message,
    code: err.code,
  });

  if (err.reason?.servers) {
    for (const [address, server] of err.reason.servers) {
      console.error('[MongoDB Server Detail]', {
        address,
        error: server.error?.name,
        message: server.error?.message,
        code: server.error?.code,
      });
    }
  }

  if (err.cause) {
    console.error('[Underlying Error]', {
      name: err.cause.name,
      message: err.cause.message,
      code: err.cause.code,
    });
  }

  process.exit(1);
});
