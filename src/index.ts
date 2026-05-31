import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import swaggerUi from 'swagger-ui-express';
import authRoutes from './routes/auth';
import userRoutes from './routes/users';
import swaggerSpec from './config/swagger';
import { error } from './utils/response';
import logger from './utils/logger';
import config from './config';
import prisma from './lib/prisma';
import { xssFilter } from './middleware/xssFilter';

const app = express();
const PORT = config.port;

app.use(helmet());

app.use(
  cors({
    origin: config.cors.origin,
    credentials: true,
  }),
);

const limiter = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.max,
  message: 'Too many requests from this IP, please try again later.',
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

app.use(xssFilter);

app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    logger.info(`${req.method} ${req.path} ${res.statusCode} - ${duration}ms`);
  });
  next();
});

app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec));

app.get('/api/health', async (req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({
      code: 200,
      data: {
        status: 'ok',
        timestamp: new Date().toISOString(),
        uptime: process.uptime(),
        database: 'connected',
      },
      message: 'Service is healthy',
    });
  } catch (err) {
    res.status(503).json({
      code: 503,
      data: {
        status: 'error',
        timestamp: new Date().toISOString(),
        database: 'disconnected',
      },
      message: 'Service is unhealthy',
    });
  }
});

app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);

app.use((req, res) => {
  logger.warn(`404 Not Found: ${req.method} ${req.path}`);
  return error(res, 'Not Found', 404);
});

app.use((err: Error, req: express.Request, res: express.Response, next: express.NextFunction) => {
  logger.error('Unhandled error:', err);
  return error(res, 'Internal Server Error', 500);
});

async function cleanupExpiredTokens() {
  try {
    const result = await prisma.$transaction([
      prisma.refreshToken.deleteMany({
        where: {
          OR: [{ expiresAt: { lt: new Date() } }, { revoked: true }],
        },
      }),
      prisma.blacklistedToken.deleteMany({
        where: { expiresAt: { lt: new Date() } },
      }),
    ]);

    if (result[0].count > 0 || result[1].count > 0) {
      logger.info(`Cleaned up ${result[0].count} expired refresh tokens and ${result[1].count} blacklisted tokens`);
    }
  } catch (err) {
    logger.error('Error cleaning up expired tokens:', err);
  }
}

setInterval(cleanupExpiredTokens, 60 * 60 * 1000);

app.listen(PORT, () => {
  logger.info(`Server is running on http://localhost:${PORT}`);
  logger.info(`Swagger UI: http://localhost:${PORT}/api-docs`);
  logger.info(`Environment: ${config.nodeEnv}`);
});

process.on('SIGTERM', async () => {
  logger.info('SIGTERM signal received: closing HTTP server');
  await prisma.$disconnect();
  process.exit(0);
});

process.on('SIGINT', async () => {
  logger.info('SIGINT signal received: closing HTTP server');
  await prisma.$disconnect();
  process.exit(0);
});
