const mongoose = require('mongoose');

/**
 * Masks credentials if a MongoDB URI or auth message appears in an error string.
 */
function sanitizeDatabaseErrorMessage(message) {
  if (typeof message !== 'string') {
    return 'Database connection error';
  }
  return message.replace(/mongodb(\+srv)?:\/\/[^@\s]+@/gi, 'mongodb$1://***:***@');
}

/**
 * Configures and connects Mongoose to MongoDB with secure timeouts and filter sanitization.
 * Security decisions:
 * - strictQuery: strips unknown query fields when querying models.
 * - sanitizeFilter: neutralizes query selector objects if passed into filters.
 * - Explicit timeouts prevent hung connection pools under network degradation.
 * - Never logs the full MONGODB_URI because it contains database credentials.
 */
async function connectDatabase(mongoUri) {
  if (!mongoUri) {
    throw new Error('MONGODB_URI environment variable is required.');
  }

  mongoose.set('strictQuery', true);
  mongoose.set('sanitizeFilter', true);

  mongoose.connection.on('error', (err) => {
    console.error('[SecureHub DB Error]', sanitizeDatabaseErrorMessage(err.message));
  });

  await mongoose.connect(mongoUri, {
    autoIndex: true,
    serverSelectionTimeoutMS: 10000,
    connectTimeoutMS: 10000,
    socketTimeoutMS: 45000,
    maxPoolSize: 20,
    minPoolSize: 2,
  });

  return mongoose.connection;
}

async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
}

module.exports = {
  connectDatabase,
  disconnectDatabase,
  sanitizeDatabaseErrorMessage,
};
