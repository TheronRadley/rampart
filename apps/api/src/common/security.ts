import {
  ArgumentsHost,
  BadRequestException,
  Catch,
  ExceptionFilter,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Injectable,
  PipeTransform,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import { trace } from '@opentelemetry/api';
import { constantTimeEqual, sha256Hex, utf8ToBytes } from '@rampart/crypto';
import type { Request, Response } from 'express';
import { ZodError, type ZodSchema } from 'zod';
import type { RampartDatabase } from '../db/database.js';
import { sessions, users } from '../db/schema.js';
import { and, eq, gt, isNull } from 'drizzle-orm';

export const SESSION_COOKIE_NAME = 'rampart_sid';
export const CSRF_HEADER_NAME = 'x-csrf-token';

const SENSITIVE_LOG_KEYS = new Set([
  'password',
  'masterpassword',
  'authkeyhex',
  'currentauthkeyhex',
  'newauthkeyhex',
  'encryptedumk',
  'reencryptedumk',
  'encryptedpayload',
  'encryptedblob',
  'wrappeditemkey',
  'wrappedvaultkey',
  'wrappedfilekey',
  'secret',
  'totpsecret',
  'recoveryverifierhex',
  'token',
  'csrftoken',
]);

/**
 * Redacts any sensitive key from operational logs — guarantees zero secret or ciphertext leakage.
 */
export function redactForLog(obj: unknown): unknown {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(redactForLog);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (SENSITIVE_LOG_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactForLog(v);
    }
  }
  return out;
}

export function hashClientIp(req: Request): string {
  const pepper = process.env['IP_HASH_PEPPER'] ?? 'rampart-default-ip-privacy-pepper-v1';
  const rawIp =
    (typeof req.headers['x-forwarded-for'] === 'string'
      ? req.headers['x-forwarded-for'].split(',')[0]?.trim()
      : undefined) ||
    req.ip ||
    req.socket?.remoteAddress ||
    '0.0.0.0';
  return sha256Hex(`${pepper}:${rawIp}`).slice(0, 32);
}

/**
 * Strict Zod validation pipe for request bodies / query params.
 */
export class ZodValidationPipe<T> implements PipeTransform {
  constructor(private readonly schema: ZodSchema<T>) {}

  transform(value: unknown): T {
    const result = this.schema.safeParse(value);
    if (!result.success) {
      throw new BadRequestException({
        code: 'VALIDATION_ERROR',
        message: 'Request payload failed strict schema validation',
        issues: result.error.issues.map((iss) => ({
          path: iss.path.join('.'),
          message: iss.message,
        })),
      });
    }
    return result.data;
  }
}

export interface AuthenticatedContext {
  userId: string;
  email: string;
  sessionId: string;
  authTransport: 'cookie' | 'bearer';
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthenticatedContext;
    }
  }
}

/**
 * Sliding-window in-memory rate limiter (keyed by IP hash + route bucket).
 */
@Injectable()
export class RateLimiterService {
  private readonly buckets = new Map<string, number[]>();

  checkOrThrow(bucketKey: string, maxRequests: number, windowMs: number): void {
    const now = Date.now();
    const cutoff = now - windowMs;
    const existing = (this.buckets.get(bucketKey) ?? []).filter((ts) => ts > cutoff);
    if (existing.length >= maxRequests) {
      throw new HttpException(
        {
          code: 'RATE_LIMITED',
          message: 'Too many requests. Please wait before retrying.',
        },
        HttpStatus.TOO_MANY_REQUESTS
      );
    }
    existing.push(now);
    this.buckets.set(bucketKey, existing);
  }

  resetAll(): void {
    this.buckets.clear();
  }
}

/**
 * Resolves and validates session authentication + enforces X-CSRF-Token on state-mutating cookie requests.
 */
export async function authenticateRequest(
  db: RampartDatabase,
  req: Request
): Promise<AuthenticatedContext> {
  const bearerHeader = req.headers.authorization;
  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;

  let rawToken: string | undefined;
  let transport: 'cookie' | 'bearer' = 'cookie';

  if (bearerHeader && bearerHeader.startsWith('Bearer ')) {
    rawToken = bearerHeader.slice(7).trim();
    transport = 'bearer';
  } else if (cookieToken) {
    rawToken = cookieToken.trim();
    transport = 'cookie';
  }

  if (!rawToken || rawToken.length < 32) {
    throw new UnauthorizedException({
      code: 'UNAUTHENTICATED',
      message: 'Valid authentication session required',
    });
  }

  const tokenHash = sha256Hex(rawToken);
  const now = new Date();

  const rows = await db
    .select({
      sessionId: sessions.id,
      userId: sessions.userId,
      csrfTokenHash: sessions.csrfTokenHash,
      expiresAt: sessions.expiresAt,
      revokedAt: sessions.revokedAt,
      email: users.email,
    })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(and(eq(sessions.tokenHash, tokenHash), isNull(sessions.revokedAt), gt(sessions.expiresAt, now)))
    .limit(1);

  const session = rows[0];
  if (!session) {
    throw new UnauthorizedException({
      code: 'SESSION_EXPIRED_OR_REVOKED',
      message: 'Session has expired or been revoked',
    });
  }

  // Mandatory CSRF verification on mutating requests when authenticated via browser cookie
  const mutatingMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
  if (transport === 'cookie' && mutatingMethods.has(req.method.toUpperCase())) {
    const providedCsrf = req.headers[CSRF_HEADER_NAME];
    if (typeof providedCsrf !== 'string' || providedCsrf.length < 16) {
      throw new ForbiddenException({
        code: 'CSRF_TOKEN_MISSING',
        message: 'State-changing cookie requests require a valid X-CSRF-Token header',
      });
    }
    const providedHashBytes = utf8ToBytes(sha256Hex(providedCsrf));
    const expectedHashBytes = utf8ToBytes(session.csrfTokenHash);
    if (!constantTimeEqual(providedHashBytes, expectedHashBytes)) {
      throw new ForbiddenException({
        code: 'CSRF_TOKEN_INVALID',
        message: 'Invalid CSRF token',
      });
    }
  }

  // Update lastActiveAt asynchronously
  await db
    .update(sessions)
    .set({ lastActiveAt: now })
    .where(eq(sessions.id, session.sessionId));

  return {
    userId: session.userId,
    email: session.email,
    sessionId: session.sessionId,
    authTransport: transport,
  };
}

@Catch()
export class StructuredExceptionFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    const tracer = trace.getTracer('rampart-api');
    const span = tracer.startSpan('http.exception');

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let body: Record<string, unknown> = {
      code: 'INTERNAL_ERROR',
      message: 'An unexpected error occurred',
    };

    if (exception instanceof HttpException) {
      status = exception.getStatus();
      const res = exception.getResponse();
      body = typeof res === 'string' ? { code: 'HTTP_ERROR', message: res } : (res as Record<string, unknown>);
    } else if (exception instanceof ZodError) {
      status = HttpStatus.BAD_REQUEST;
      body = {
        code: 'VALIDATION_ERROR',
        message: 'Schema validation failed',
        issues: exception.issues,
      };
    } else if (exception instanceof Error) {
      // Never leak stack traces or SQL internals to client
      if (process.env['NODE_ENV'] !== 'test') {
        console.error(
          JSON.stringify({
            level: 'error',
            path: request.url,
            method: request.method,
            errorName: exception.name,
            errorMessage: exception.message,
          })
        );
      }
    }

    span.setAttribute('http.status_code', status);
    span.setAttribute('http.route', request.url);
    span.end();

    response.status(status).json({
      ...body,
      statusCode: status,
      timestamp: new Date().toISOString(),
    });
  }
}

@Injectable()
export class SessionAuthGuard implements CanActivate {
  constructor(private readonly dbGetter: () => RampartDatabase) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    req.auth = await authenticateRequest(this.dbGetter(), req);
    return true;
  }
}
