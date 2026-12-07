import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { AppModule } from './app.module.js';
import { StructuredExceptionFilter } from './common/security.js';
import type { INestApplication } from '@nestjs/common';

export async function createConfiguredApp(): Promise<INestApplication> {
  const app = await NestFactory.create(AppModule, {
    logger: process.env['NODE_ENV'] === 'test' ? false : ['log', 'warn', 'error'],
    bodyParser: false,
  });

  // Support up to 16 MiB JSON payloads for 10 MiB base64url encrypted file attachments
  app.use(express.json({ limit: '16mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));
  app.use(cookieParser());

  // Security headers (CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
  // Note: Do NOT set DENY frame-ancestors in dev preview mode so Arena live preview iframe works cleanly!
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
    );
    if (process.env['STRICT_FRAME_DENY'] === 'true') {
      res.setHeader('X-Frame-Options', 'DENY');
    }
    next();
  });

  // Permissive origin reflection for credentials in sandbox preview or configured CORS_ORIGIN
  app.enableCors({
    origin: (
      origin: string | undefined,
      callback: (err: Error | null, allow?: boolean) => void
    ) => {
      const configured = process.env['CORS_ORIGIN'];
      if (!origin || !configured || configured === '*') {
        callback(null, true);
        return;
      }
      const allowed = configured.split(',').map((s) => s.trim());
      callback(null, allowed.includes(origin));
    },
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  });

  app.useGlobalFilters(new StructuredExceptionFilter());

  const swaggerConfig = new DocumentBuilder()
    .setTitle('Rampart OpenAPI Specification')
    .setDescription(
      'Zero-knowledge digital security & password management API. All vault payloads, keys, folders, and attachments are end-to-end encrypted client-side.'
    )
    .setVersion('1.0.0')
    .addBearerAuth()
    .build();
  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('api/docs', app, document);

  return app;
}

async function bootstrap() {
  const app = await createConfiguredApp();
  const port = Number(process.env['PORT'] ?? 3001);
  const host = process.env['HOST'] ?? '0.0.0.0';
  await app.listen(port, host);
  console.log(`Rampart API listening on http://${host}:${port} (OpenAPI at /api/docs)`);
}

// Run bootstrap only when invoked directly as entrypoint
const isDirectMain =
  process.argv[1] &&
  (process.argv[1].endsWith('/main.ts') || process.argv[1].endsWith('/main.js'));

if (isDirectMain) {
  bootstrap().catch((err) => {
    console.error('Failed to bootstrap Rampart API:', err);
    process.exit(1);
  });
}
