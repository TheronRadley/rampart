import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  ChangeMasterPasswordRequestSchema,
  EmailSchema,
  HexString,
  KdfChallengeRequestSchema,
  LoginRequestSchema,
  MfaVerifyLoginRequestSchema,
  RecoverAccountRequestSchema,
  RegisterRequestSchema,
  SetupRecoveryKeyRequestSchema,
} from '@rampart/shared';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { AuthGuard } from '../common/auth.guard.js';
import {
  RateLimiterService,
  SESSION_COOKIE_NAME,
  ZodValidationPipe,
  hashClientIp,
} from '../common/security.js';
import { AuthService } from './auth.service.js';

@ApiTags('Authentication & Sessions')
@Controller('api/v1/auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly rateLimiter: RateLimiterService
  ) {}

  private setSessionCookie(res: Response, sessionToken: string): void {
    const isSecure = process.env['COOKIE_SECURE'] === 'true';
    res.cookie(SESSION_COOKIE_NAME, sessionToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecure,
      path: '/',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
  }

  @Post('kdf-params')
  @HttpCode(200)
  @ApiOperation({ summary: 'Retrieve KDF parameters for email (enumeration-resistant)' })
  async getKdfParams(
    @Req() req: Request,
    @Body(new ZodValidationPipe(KdfChallengeRequestSchema)) body: { email: string }
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`kdf:${ipHash}`, 30, 60_000);
    return this.authService.getKdfParamsForEmail(body.email);
  }

  @Post('register')
  @ApiOperation({ summary: 'Register zero-knowledge account and initial vault' })
  async register(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Body(new ZodValidationPipe(RegisterRequestSchema)) body: z.infer<typeof RegisterRequestSchema>
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`register:${ipHash}`, 10, 60_000);

    const result = await this.authService.register(body, {
      ipHash,
      userAgent: String(req.headers['user-agent'] ?? '').slice(0, 256),
    });

    this.setSessionCookie(res, result.sessionToken);
    return {
      user: result.user,
      sessionToken: result.sessionToken,
      csrfToken: result.csrfToken,
      emailVerificationToken: result.emailVerificationToken,
    };
  }

  @Post('verify-email')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Verify account email token' })
  async verifyEmail(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ token: z.string().min(8).max(256) })))
    body: { token: string }
  ) {
    return this.authService.verifyEmail(req.auth!.userId, body.token);
  }

  @Post('login')
  @HttpCode(200)
  @ApiOperation({ summary: 'Authenticate using HKDF-separated AuthKey' })
  async login(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Body(new ZodValidationPipe(LoginRequestSchema)) body: z.infer<typeof LoginRequestSchema>
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`login:${ipHash}`, 15, 60_000);

    const result = await this.authService.login(body, {
      ipHash,
      userAgent: String(req.headers['user-agent'] ?? '').slice(0, 256),
    });

    if (!result.mfaRequired) {
      this.setSessionCookie(res, result.sessionToken);
    }
    return result;
  }

  @Post('mfa/verify')
  @HttpCode(200)
  @ApiOperation({ summary: 'Complete MFA challenge with TOTP or recovery code' })
  async verifyMfa(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Body(new ZodValidationPipe(MfaVerifyLoginRequestSchema))
    body: z.infer<typeof MfaVerifyLoginRequestSchema>
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`mfa:${ipHash}`, 10, 60_000);

    const result = await this.authService.verifyMfaChallenge(body);
    this.setSessionCookie(res, result.sessionToken);
    return result;
  }

  @Post('logout')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Revoke current session and clear session cookie' })
  async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    await this.authService.revokeSession(req.auth!.userId, req.auth!.sessionId);
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    return { loggedOut: true };
  }

  @Get('me')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Fetch authenticated user profile and encrypted keyring' })
  async getMe(@Req() req: Request) {
    return this.authService.getCurrentProfile(req.auth!.userId);
  }

  @Post('mfa/enroll')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Begin TOTP MFA enrollment for Rampart account login' })
  async enrollMfa(@Req() req: Request) {
    return this.authService.beginMfaEnrollment(req.auth!.userId);
  }

  @Post('mfa/confirm')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Confirm TOTP MFA enrollment and issue recovery codes' })
  async confirmMfa(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ code: z.string().min(6).max(12) })))
    body: { code: string }
  ) {
    return this.authService.confirmMfaEnrollment(req.auth!.userId, body.code);
  }

  @Post('mfa/disable')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Disable account MFA after Master Password AuthKey verification' })
  async disableMfa(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ currentAuthKeyHex: HexString })))
    body: { currentAuthKeyHex: string }
  ) {
    await this.authService.disableMfa(req.auth!.userId, body.currentAuthKeyHex);
    return { mfaEnabled: false };
  }

  @Post('password/change')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Rotate Master Password, KDF salt, AuthKey, and wrapped UMK' })
  async changePassword(
    @Req() req: Request,
    @Body(new ZodValidationPipe(ChangeMasterPasswordRequestSchema))
    body: z.infer<typeof ChangeMasterPasswordRequestSchema>
  ) {
    await this.authService.changeMasterPassword(req.auth!.userId, req.auth!.sessionId, body);
    return { updated: true };
  }

  @Post('recovery/setup')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Store UMK wrapped under user-held zero-knowledge Recovery Key' })
  async setupRecovery(
    @Req() req: Request,
    @Body(new ZodValidationPipe(SetupRecoveryKeyRequestSchema))
    body: z.infer<typeof SetupRecoveryKeyRequestSchema>
  ) {
    await this.authService.configureRecoveryKey(
      req.auth!.userId,
      body.currentAuthKeyHex,
      body.recoveryWrappedUmk,
      body.recoveryVerifierHex
    );
    return { configured: true };
  }

  @Post('recovery/lookup-user')
  @HttpCode(200)
  @ApiOperation({ summary: 'Lookup userId by email so client can derive user-bound RecoveryVerifier' })
  async lookupRecoveryUser(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ email: EmailSchema }))) body: { email: string }
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`recovery-lookup:${ipHash}`, 10, 60_000);
    return this.authService.lookupRecoveryContext(body.email);
  }

  @Post('recovery/challenge')
  @HttpCode(200)
  @ApiOperation({ summary: 'Fetch recovery-wrapped UMK after verifying RecoveryVerifier' })
  async recoveryChallenge(
    @Req() req: Request,
    @Body(
      new ZodValidationPipe(
        z.object({
          email: EmailSchema,
          recoveryVerifierHex: HexString,
        })
      )
    )
    body: { email: string; recoveryVerifierHex: string }
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`recovery:${ipHash}`, 8, 60_000);
    return this.authService.getRecoveryChallenge(body.email, body.recoveryVerifierHex);
  }

  @Post('recovery/complete')
  @HttpCode(200)
  @ApiOperation({ summary: 'Complete zero-knowledge account recovery with re-wrapped UMK' })
  async completeRecovery(
    @Req() req: Request,
    @Body(new ZodValidationPipe(RecoverAccountRequestSchema))
    body: z.infer<typeof RecoverAccountRequestSchema>
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`recovery:${ipHash}`, 8, 60_000);
    return this.authService.completeAccountRecovery(body, {
      ipHash,
      userAgent: String(req.headers['user-agent'] ?? '').slice(0, 256),
    });
  }

  @Get('sessions')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'List active sessions' })
  async listSessions(@Req() req: Request) {
    return this.authService.listSessions(req.auth!.userId, req.auth!.sessionId);
  }

  @Delete('sessions/others')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Revoke all sessions other than current' })
  async revokeOtherSessions(@Req() req: Request) {
    await this.authService.revokeAllOtherSessions(req.auth!.userId, req.auth!.sessionId);
    return { revokedOthers: true };
  }

  @Delete('sessions/:sessionId')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Revoke a specific session' })
  async revokeSession(
    @Req() req: Request,
    @Param('sessionId', new ZodValidationPipe(z.string().uuid())) sessionId: string
  ) {
    await this.authService.revokeSession(req.auth!.userId, sessionId);
    return { revoked: true };
  }

  @Get('devices')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'List recognized devices' })
  async listDevices(@Req() req: Request) {
    return this.authService.listDevices(req.auth!.userId);
  }

  @Delete('devices/:deviceId')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Revoke a device and its active sessions' })
  async revokeDevice(
    @Req() req: Request,
    @Param('deviceId', new ZodValidationPipe(z.string().uuid())) deviceId: string
  ) {
    await this.authService.revokeDevice(req.auth!.userId, deviceId);
    return { revoked: true };
  }
}
