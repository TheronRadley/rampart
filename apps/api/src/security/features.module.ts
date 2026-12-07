import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  HttpCode,
  Inject,
  Injectable,
  NotFoundException,
  Param,
  Patch,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import {
  hashServerAuthVerifier,
  queryOfflineBreachRange,
  verifyServerAuthVerifier,
} from '@rampart/crypto';
import {
  CreateEmergencyContactRequestSchema,
  CreateShareLinkRequestSchema,
  HexString,
  RecordHealthSnapshotRequestSchema,
  UploadAttachmentRequestSchema,
  UserPreferencesSchema,
} from '@rampart/shared';
import { and, desc, eq, gt, isNull, lte, or, sql } from 'drizzle-orm';
import type { Request } from 'express';
import { z } from 'zod';
import { AuthService } from '../auth/auth.service.js';
import { AuthGuard, VaultAccessService } from '../common/auth.guard.js';
import { RateLimiterService, ZodValidationPipe, hashClientIp } from '../common/security.js';
import { DB_TOKEN, type RampartDatabase } from '../db/database.js';
import {
  attachments,
  devices,
  emergencyContacts,
  healthSnapshots,
  securityEvents,
  sessions,
  shareLinks,
  users,
  vaultFolders,
  vaultItems,
  vaultMembers,
  vaults,
} from '../db/schema.js';

// ============================================================================
// 1. Encrypted File Attachments Service & Controller
// ============================================================================

@Injectable()
export class AttachmentsService {
  constructor(
    @Inject(DB_TOKEN) private readonly db: RampartDatabase,
    private readonly access: VaultAccessService,
    private readonly authService: AuthService
  ) {}

  async getQuotaSummary(userId: string) {
    const [user] = await this.db
      .select({ quota: users.storageQuotaBytes })
      .from(users)
      .where(eq(users.id, userId))
      .limit(1);

    const [usage] = await this.db
      .select({ total: sql<number>`COALESCE(SUM(${attachments.sizeBytes}), 0)` })
      .from(attachments)
      .where(eq(attachments.uploaderId, userId));

    return {
      usedBytes: Number(usage?.total ?? 0),
      quotaBytes: Number(user?.quota ?? 100 * 1024 * 1024),
    };
  }

  async listAllVaultAttachments(userId: string, vaultId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');
    return this.db
      .select({
        id: attachments.id,
        vaultId: attachments.vaultId,
        itemId: attachments.itemId,
        uploaderId: attachments.uploaderId,
        encryptedMetadata: attachments.encryptedMetadata,
        wrappedFileKey: attachments.wrappedFileKey,
        sizeBytes: attachments.sizeBytes,
        createdAt: attachments.createdAt,
      })
      .from(attachments)
      .where(eq(attachments.vaultId, vaultId))
      .orderBy(desc(attachments.createdAt));
  }

  async uploadAttachment(
    userId: string,
    vaultId: string,
    body: z.infer<typeof UploadAttachmentRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');

    const [item] = await this.db
      .select({ id: vaultItems.id })
      .from(vaultItems)
      .where(and(eq(vaultItems.id, body.itemId), eq(vaultItems.vaultId, vaultId)))
      .limit(1);

    if (!item) {
      throw new NotFoundException({ code: 'ITEM_NOT_FOUND', message: 'Target vault item not found' });
    }

    const quota = await this.getQuotaSummary(userId);
    if (quota.usedBytes + body.sizeBytes > quota.quotaBytes) {
      throw new BadRequestException({
        code: 'STORAGE_QUOTA_EXCEEDED',
        message: 'Uploading this encrypted attachment would exceed your storage quota',
      });
    }

    const [created] = await this.db
      .insert(attachments)
      .values({
        id: body.id,
        vaultId,
        itemId: body.itemId,
        uploaderId: userId,
        encryptedMetadata: body.encryptedMetadata,
        encryptedBlob: body.encryptedBlob,
        wrappedFileKey: body.wrappedFileKey,
        sizeBytes: body.sizeBytes,
      })
      .returning();

    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'attachment.uploaded',
      severity: 'info',
      description: `Encrypted attachment uploaded (${Math.ceil(body.sizeBytes / 1024)} KiB).`,
      ipHash: '',
      userAgent: '',
    });

    const { encryptedBlob: _omittedBlob, ...safeAttachment } = created!;
    return safeAttachment;
  }

  async downloadAttachment(userId: string, vaultId: string, attachmentId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');
    const [found] = await this.db
      .select()
      .from(attachments)
      .where(and(eq(attachments.id, attachmentId), eq(attachments.vaultId, vaultId)))
      .limit(1);

    if (!found) {
      throw new NotFoundException({ code: 'ATTACHMENT_NOT_FOUND', message: 'Attachment not found' });
    }
    return found;
  }

  async deleteAttachment(userId: string, vaultId: string, attachmentId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    await this.db
      .delete(attachments)
      .where(and(eq(attachments.id, attachmentId), eq(attachments.vaultId, vaultId)));
    return { deleted: true };
  }
}

@ApiTags('Encrypted Attachments')
@Controller('api/v1/attachments')
@UseGuards(AuthGuard)
export class AttachmentsController {
  constructor(private readonly attachmentsService: AttachmentsService) {}

  @Get('quota')
  async getQuota(@Req() req: Request) {
    return this.attachmentsService.getQuotaSummary(req.auth!.userId);
  }

  @Get('vault/:vaultId')
  async listVaultAttachments(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string
  ) {
    return this.attachmentsService.listAllVaultAttachments(req.auth!.userId, vaultId);
  }

  @Post('vault/:vaultId')
  async upload(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(UploadAttachmentRequestSchema))
    body: z.infer<typeof UploadAttachmentRequestSchema>
  ) {
    return this.attachmentsService.uploadAttachment(req.auth!.userId, vaultId, body);
  }

  @Get('vault/:vaultId/:attachmentId')
  async download(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('attachmentId', new ZodValidationPipe(z.string().uuid())) attachmentId: string
  ) {
    return this.attachmentsService.downloadAttachment(req.auth!.userId, vaultId, attachmentId);
  }

  @Delete('vault/:vaultId/:attachmentId')
  async remove(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('attachmentId', new ZodValidationPipe(z.string().uuid())) attachmentId: string
  ) {
    return this.attachmentsService.deleteAttachment(req.auth!.userId, vaultId, attachmentId);
  }
}

// ============================================================================
// 2. Zero-Knowledge Ephemeral Sharing Links Service & Controller
// ============================================================================

@Injectable()
export class SharingService {
  constructor(
    @Inject(DB_TOKEN) private readonly db: RampartDatabase,
    private readonly access: VaultAccessService,
    private readonly authService: AuthService
  ) {}

  async createShareLink(userId: string, body: z.infer<typeof CreateShareLinkRequestSchema>) {
    await this.access.assertVaultRole(userId, body.vaultId, 'editor');

    const [item] = await this.db
      .select({ id: vaultItems.id })
      .from(vaultItems)
      .where(and(eq(vaultItems.id, body.itemId), eq(vaultItems.vaultId, body.vaultId)))
      .limit(1);
    if (!item) {
      throw new NotFoundException({ code: 'ITEM_NOT_FOUND', message: 'Item not found in vault' });
    }

    const expiresAt = new Date(Date.now() + body.expiresInHours * 3600 * 1000);
    const passcodeVerifierHash = body.passcodeVerifierHex
      ? hashServerAuthVerifier(body.passcodeVerifierHex, { memoryKiB: 8192, iterations: 1 })
      : null;

    const [created] = await this.db
      .insert(shareLinks)
      .values({
        vaultId: body.vaultId,
        itemId: body.itemId,
        creatorId: userId,
        tokenId: body.tokenId,
        encryptedSharePayload: body.encryptedSharePayload,
        recipientEmail: body.recipientEmail ?? null,
        permissions: body.permissions,
        maxViews: body.maxViews,
        expiresAt,
        passcodeVerifierHash,
      })
      .returning();

    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'sharing.link_created',
      severity: 'info',
      description: `Created encrypted share link (expires ${expiresAt.toISOString()}).`,
      ipHash: '',
      userAgent: '',
    });

    return {
      id: created!.id,
      tokenId: created!.tokenId,
      vaultId: created!.vaultId,
      itemId: created!.itemId,
      recipientEmail: created!.recipientEmail,
      permissions: created!.permissions,
      maxViews: created!.maxViews,
      viewCount: created!.viewCount,
      requiresPasscode: Boolean(created!.passcodeVerifierHash),
      expiresAt: created!.expiresAt,
      revokedAt: created!.revokedAt,
      createdAt: created!.createdAt,
    };
  }

  async listCreatedShareLinks(userId: string) {
    return this.db
      .select({
        id: shareLinks.id,
        tokenId: shareLinks.tokenId,
        vaultId: shareLinks.vaultId,
        itemId: shareLinks.itemId,
        recipientEmail: shareLinks.recipientEmail,
        permissions: shareLinks.permissions,
        maxViews: shareLinks.maxViews,
        viewCount: shareLinks.viewCount,
        failedAttempts: shareLinks.failedAttempts,
        expiresAt: shareLinks.expiresAt,
        revokedAt: shareLinks.revokedAt,
        lastAccessedAt: shareLinks.lastAccessedAt,
        createdAt: shareLinks.createdAt,
      })
      .from(shareLinks)
      .where(eq(shareLinks.creatorId, userId))
      .orderBy(desc(shareLinks.createdAt));
  }

  async revokeShareLink(userId: string, shareId: string) {
    const [updated] = await this.db
      .update(shareLinks)
      .set({ revokedAt: new Date() })
      .where(and(eq(shareLinks.id, shareId), eq(shareLinks.creatorId, userId)))
      .returning();

    if (!updated) throw new NotFoundException();

    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'sharing.link_revoked',
      severity: 'info',
      description: `Revoked encrypted share link ${updated.tokenId.slice(0, 8)}.`,
      ipHash: '',
      userAgent: '',
    });

    return { revoked: true };
  }

  async consumeShareLink(tokenId: string, passcodeVerifierHex?: string) {
    const now = new Date();
    const [link] = await this.db
      .select()
      .from(shareLinks)
      .where(eq(shareLinks.tokenId, tokenId))
      .limit(1);

    if (!link || link.revokedAt || link.expiresAt <= now) {
      throw new NotFoundException({
        code: 'SHARE_LINK_UNAVAILABLE',
        message: 'This share link does not exist, has expired, or has been revoked',
      });
    }

    if (link.failedAttempts >= 5) {
      throw new ForbiddenException({
        code: 'SHARE_LINK_LOCKED',
        message: 'Share link disabled due to excessive failed passcode attempts',
      });
    }

    if (link.maxViews !== null && link.viewCount >= link.maxViews) {
      throw new NotFoundException({
        code: 'SHARE_LINK_EXHAUSTED',
        message: 'This share link has reached its maximum allowed view count',
      });
    }

    if (link.passcodeVerifierHash) {
      if (!passcodeVerifierHex) {
        return {
          requiresPasscode: true,
          tokenId: link.tokenId,
        };
      }
      const ok = verifyServerAuthVerifier(passcodeVerifierHex, link.passcodeVerifierHash);
      if (!ok) {
        await this.db
          .update(shareLinks)
          .set({ failedAttempts: link.failedAttempts + 1 })
          .where(eq(shareLinks.id, link.id));
        throw new ForbiddenException({
          code: 'INVALID_SHARE_PASSCODE',
          message: 'Incorrect share passcode',
        });
      }
    }

    // Atomic conditional view increment to guarantee strict maxViews enforcement
    const updatedRows = await this.db
      .update(shareLinks)
      .set({
        viewCount: sql`${shareLinks.viewCount} + 1`,
        lastAccessedAt: now,
      })
      .where(
        and(
          eq(shareLinks.id, link.id),
          isNull(shareLinks.revokedAt),
          gt(shareLinks.expiresAt, now),
          or(isNull(shareLinks.maxViews), sql`${shareLinks.viewCount} < ${shareLinks.maxViews}`)
        )
      )
      .returning();

    const updated = updatedRows[0];
    if (!updated) {
      throw new NotFoundException({
        code: 'SHARE_LINK_EXHAUSTED',
        message: 'Share link view limit reached',
      });
    }

    await this.authService.recordSecurityEvent({
      userId: link.creatorId,
      eventType: 'sharing.link_accessed',
      severity: 'info',
      description: `Share link ${link.tokenId.slice(0, 8)} accessed (view ${updated.viewCount}${
        updated.maxViews ? `/${updated.maxViews}` : ''
      }).`,
      ipHash: '',
      userAgent: '',
    });

    return {
      requiresPasscode: false,
      tokenId: updated.tokenId,
      permissions: updated.permissions,
      encryptedSharePayload: updated.encryptedSharePayload,
      viewCount: updated.viewCount,
      maxViews: updated.maxViews,
      expiresAt: updated.expiresAt,
    };
  }
}

@ApiTags('Zero-Knowledge Sharing')
@Controller('api/v1/sharing')
export class SharingController {
  constructor(
    private readonly sharingService: SharingService,
    private readonly rateLimiter: RateLimiterService
  ) {}

  @Post('links')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Create revocable zero-knowledge share link (#fragment key stays client-side)' })
  async createLink(
    @Req() req: Request,
    @Body(new ZodValidationPipe(CreateShareLinkRequestSchema))
    body: z.infer<typeof CreateShareLinkRequestSchema>
  ) {
    return this.sharingService.createShareLink(req.auth!.userId, body);
  }

  @Get('links')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'List share links created by current user with access counts' })
  async listLinks(@Req() req: Request) {
    return this.sharingService.listCreatedShareLinks(req.auth!.userId);
  }

  @Delete('links/:shareId')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Immediately revoke a share link' })
  async revokeLink(
    @Req() req: Request,
    @Param('shareId', new ZodValidationPipe(z.string().uuid())) shareId: string
  ) {
    return this.sharingService.revokeShareLink(req.auth!.userId, shareId);
  }

  @Post('public/:tokenId/consume')
  @HttpCode(200)
  @ApiOperation({ summary: 'Consume an active share link ciphertext (fragment key required on client)' })
  async consumePublicLink(
    @Req() req: Request,
    @Param('tokenId') tokenId: string,
    @Body(new ZodValidationPipe(z.object({ passcodeVerifierHex: HexString.optional() })))
    body: { passcodeVerifierHex?: string }
  ) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`share-consume:${ipHash}`, 20, 60_000);
    return this.sharingService.consumeShareLink(tokenId, body.passcodeVerifierHex);
  }
}

// ============================================================================
// 3. Emergency Access Waiting-Period Escrow Service & Controller
// ============================================================================

@Injectable()
export class EmergencyService {
  constructor(
    @Inject(DB_TOKEN) private readonly db: RampartDatabase,
    private readonly authService: AuthService
  ) {}

  async designateEmergencyContact(
    grantorId: string,
    body: z.infer<typeof CreateEmergencyContactRequestSchema>
  ) {
    const granteeEmail = body.granteeEmail.trim().toLowerCase();
    const [grantee] = await this.db
      .select()
      .from(users)
      .where(eq(users.email, granteeEmail))
      .limit(1);

    if (!grantee) {
      throw new NotFoundException({
        code: 'GRANTEE_NOT_FOUND',
        message: 'Trusted contact must have a registered Rampart account with identity keys',
      });
    }
    if (grantee.id === grantorId) {
      throw new BadRequestException({
        code: 'SELF_EMERGENCY_CONTACT',
        message: 'Cannot designate your own account as an emergency contact',
      });
    }

    const [created] = await this.db
      .insert(emergencyContacts)
      .values({
        grantorId,
        granteeUserId: grantee.id,
        granteeEmail: grantee.email,
        accessLevel: body.accessLevel,
        waitDays: body.waitDays,
        status: 'active',
        ecdhWrappedUmk: body.ecdhWrappedUmk,
      })
      .returning();

    await this.authService.recordSecurityEvent({
      userId: grantorId,
      eventType: 'emergency.contact_added',
      severity: 'warning',
      description: `Designated ${grantee.email} as trusted emergency contact (${body.waitDays}-day waiting period).`,
      ipHash: '',
      userAgent: '',
    });

    await this.authService.recordSecurityEvent({
      userId: grantee.id,
      eventType: 'emergency.designated_as_contact',
      severity: 'info',
      description: `You were designated as a trusted emergency contact (${body.waitDays}-day wait period).`,
      ipHash: '',
      userAgent: '',
    });

    // Never return ecdhWrappedUmk until authorized!
    const { ecdhWrappedUmk: _omitted, ...safeRecord } = created!;
    return safeRecord;
  }

  async listEmergencyRelationships(userId: string) {
    const grantedByMeRows = await this.db
      .select({
        id: emergencyContacts.id,
        granteeUserId: emergencyContacts.granteeUserId,
        granteeEmail: emergencyContacts.granteeEmail,
        accessLevel: emergencyContacts.accessLevel,
        waitDays: emergencyContacts.waitDays,
        status: emergencyContacts.status,
        requestedAt: emergencyContacts.requestedAt,
        unlocksAt: emergencyContacts.unlocksAt,
        resolvedAt: emergencyContacts.resolvedAt,
        requestReason: emergencyContacts.requestReason,
        createdAt: emergencyContacts.createdAt,
      })
      .from(emergencyContacts)
      .where(eq(emergencyContacts.grantorId, userId))
      .orderBy(desc(emergencyContacts.createdAt));

    const grantedToMeRows = await this.db
      .select({
        id: emergencyContacts.id,
        grantorId: emergencyContacts.grantorId,
        grantorEmail: users.email,
        grantorDisplayName: users.displayName,
        grantorPublicSigningKey: users.publicSigningKey,
        accessLevel: emergencyContacts.accessLevel,
        waitDays: emergencyContacts.waitDays,
        status: emergencyContacts.status,
        requestedAt: emergencyContacts.requestedAt,
        unlocksAt: emergencyContacts.unlocksAt,
        resolvedAt: emergencyContacts.resolvedAt,
        requestReason: emergencyContacts.requestReason,
        createdAt: emergencyContacts.createdAt,
      })
      .from(emergencyContacts)
      .innerJoin(users, eq(emergencyContacts.grantorId, users.id))
      .where(eq(emergencyContacts.granteeUserId, userId))
      .orderBy(desc(emergencyContacts.createdAt));

    return {
      grantedByMe: grantedByMeRows,
      grantedToMe: grantedToMeRows,
    };
  }

  async initiateEmergencyRequest(granteeId: string, contactId: string, reason: string) {
    const [record] = await this.db
      .select()
      .from(emergencyContacts)
      .where(and(eq(emergencyContacts.id, contactId), eq(emergencyContacts.granteeUserId, granteeId)))
      .limit(1);

    if (!record || record.status === 'revoked') {
      throw new NotFoundException({ code: 'EMERGENCY_CONTACT_NOT_FOUND', message: 'Grant not active' });
    }

    const now = new Date();
    const unlocksAt = new Date(now.getTime() + record.waitDays * 86400 * 1000);

    const [updated] = await this.db
      .update(emergencyContacts)
      .set({
        status: 'requested',
        requestedAt: now,
        unlocksAt,
        requestReason: reason.slice(0, 500),
      })
      .where(eq(emergencyContacts.id, contactId))
      .returning();

    await this.authService.recordSecurityEvent({
      userId: record.grantorId,
      eventType: 'emergency.access_requested',
      severity: 'critical',
      description: `URGENT: ${record.granteeEmail} requested Emergency Access. Reject before ${unlocksAt.toISOString()} if unauthorized.`,
      ipHash: '',
      userAgent: '',
    });

    const { ecdhWrappedUmk: _omitted, ...safe } = updated!;
    return safe;
  }

  async grantorDecide(
    grantorId: string,
    contactId: string,
    decision: 'approve' | 'reject' | 'revoke'
  ) {
    const [record] = await this.db
      .select()
      .from(emergencyContacts)
      .where(and(eq(emergencyContacts.id, contactId), eq(emergencyContacts.grantorId, grantorId)))
      .limit(1);

    if (!record) throw new NotFoundException();

    const nextStatus =
      decision === 'approve' ? 'approved' : decision === 'reject' ? 'rejected' : 'revoked';

    const [updated] = await this.db
      .update(emergencyContacts)
      .set({
        status: nextStatus,
        resolvedAt: new Date(),
      })
      .where(eq(emergencyContacts.id, contactId))
      .returning();

    await this.authService.recordSecurityEvent({
      userId: grantorId,
      eventType: `emergency.request_${nextStatus}`,
      severity: nextStatus === 'approved' ? 'warning' : 'info',
      description: `Emergency access grant for ${record.granteeEmail} marked '${nextStatus}'.`,
      ipHash: '',
      userAgent: '',
    });

    const { ecdhWrappedUmk: _omitted, ...safe } = updated!;
    return safe;
  }

  /**
   * Releases the ECDH-sealed UMK ONLY if grantor explicitly approved OR waiting period has elapsed
   * while still in 'requested' status without rejection or revocation.
   */
  async claimEmergencyEnvelope(granteeId: string, contactId: string) {
    const [record] = await this.db
      .select()
      .from(emergencyContacts)
      .where(and(eq(emergencyContacts.id, contactId), eq(emergencyContacts.granteeUserId, granteeId)))
      .limit(1);

    if (!record) throw new NotFoundException();

    if (record.status === 'revoked' || record.status === 'rejected') {
      throw new ForbiddenException({
        code: 'EMERGENCY_REQUEST_DENIED',
        message: `Emergency access was ${record.status} by the account owner`,
      });
    }

    const now = new Date();
    const waitElapsed =
      record.status === 'requested' && record.unlocksAt !== null && record.unlocksAt <= now;

    if (record.status !== 'approved' && !waitElapsed) {
      throw new ForbiddenException({
        code: 'EMERGENCY_WAITING_PERIOD_ACTIVE',
        message: record.unlocksAt
          ? `Waiting period has not elapsed. Unlocks at ${record.unlocksAt.toISOString()}`
          : 'Emergency access has not been requested yet',
      });
    }

    const [grantor] = await this.db
      .select({ email: users.email, publicSigningKey: users.publicSigningKey })
      .from(users)
      .where(eq(users.id, record.grantorId))
      .limit(1);

    await this.authService.recordSecurityEvent({
      userId: record.grantorId,
      eventType: 'emergency.envelope_claimed',
      severity: 'critical',
      description: `Emergency contact ${record.granteeEmail} retrieved sealed recovery envelope.`,
      ipHash: '',
      userAgent: '',
    });

    return {
      contactId: record.id,
      grantorId: record.grantorId,
      grantorEmail: grantor?.email ?? '',
      grantorPublicSigningKey: grantor?.publicSigningKey ?? '',
      accessLevel: record.accessLevel,
      ecdhWrappedUmk: record.ecdhWrappedUmk,
    };
  }
}

@ApiTags('Emergency Access')
@Controller('api/v1/emergency')
@UseGuards(AuthGuard)
export class EmergencyController {
  constructor(private readonly emergencyService: EmergencyService) {}

  @Get()
  async list(@Req() req: Request) {
    return this.emergencyService.listEmergencyRelationships(req.auth!.userId);
  }

  @Post('contacts')
  async create(
    @Req() req: Request,
    @Body(new ZodValidationPipe(CreateEmergencyContactRequestSchema))
    body: z.infer<typeof CreateEmergencyContactRequestSchema>
  ) {
    return this.emergencyService.designateEmergencyContact(req.auth!.userId, body);
  }

  @Post('contacts/:contactId/request')
  @HttpCode(200)
  async requestAccess(
    @Req() req: Request,
    @Param('contactId', new ZodValidationPipe(z.string().uuid())) contactId: string,
    @Body(new ZodValidationPipe(z.object({ reason: z.string().max(500).default('') })))
    body: { reason: string }
  ) {
    return this.emergencyService.initiateEmergencyRequest(
      req.auth!.userId,
      contactId,
      body.reason
    );
  }

  @Post('contacts/:contactId/decision')
  @HttpCode(200)
  async decide(
    @Req() req: Request,
    @Param('contactId', new ZodValidationPipe(z.string().uuid())) contactId: string,
    @Body(
      new ZodValidationPipe(z.object({ decision: z.enum(['approve', 'reject', 'revoke']) }))
    )
    body: { decision: 'approve' | 'reject' | 'revoke' }
  ) {
    return this.emergencyService.grantorDecide(req.auth!.userId, contactId, body.decision);
  }

  @Get('contacts/:contactId/claim')
  async claim(
    @Req() req: Request,
    @Param('contactId', new ZodValidationPipe(z.string().uuid())) contactId: string
  ) {
    return this.emergencyService.claimEmergencyEnvelope(req.auth!.userId, contactId);
  }
}

// ============================================================================
// 4. Security Monitoring, HIBP k-Anonymity Range Proxy & User Data Governance
// ============================================================================

@Injectable()
export class SecurityAndAccountService {
  private readonly hibpPrefixCache = new Map<
    string,
    { body: string; source: 'hibp-live' | 'offline-corpus'; expiresAtMs: number }
  >();

  constructor(
    @Inject(DB_TOKEN) private readonly db: RampartDatabase,
    private readonly access: VaultAccessService,
    private readonly authService: AuthService
  ) {}

  /**
   * Privacy-preserving k-anonymity range lookup.
   * Accepts ONLY a 5-character uppercase hex SHA-1 prefix (never a password or full hash!).
   */
  async queryHibpRange(prefix5HexRaw: string): Promise<{
    prefix: string;
    source: 'hibp-live' | 'offline-corpus';
    rangeText: string;
    cached: boolean;
  }> {
    const prefix = prefix5HexRaw.trim().toUpperCase();
    if (!/^[0-9A-F]{5}$/.test(prefix)) {
      throw new BadRequestException({
        code: 'INVALID_K_ANONYMITY_PREFIX',
        message: 'HIBP range query strictly accepts only a 5-character hexadecimal SHA-1 prefix',
      });
    }

    const cached = this.hibpPrefixCache.get(prefix);
    if (cached && cached.expiresAtMs > Date.now()) {
      return {
        prefix,
        source: cached.source,
        rangeText: cached.body,
        cached: true,
      };
    }

    // Attempt live HIBP Pwned Passwords v3 range API with Add-Padding: true unless disabled
    if (process.env['DISABLE_LIVE_HIBP'] !== 'true' && process.env['NODE_ENV'] !== 'test') {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
          headers: {
            'Add-Padding': 'true',
            'User-Agent': 'Rampart-OpenSource-Password-Manager/1.0',
          },
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (response.ok) {
          const text = await response.text();
          this.hibpPrefixCache.set(prefix, {
            body: text,
            source: 'hibp-live',
            expiresAtMs: Date.now() + 15 * 60 * 1000,
          });
          return {
            prefix,
            source: 'hibp-live',
            rangeText: text,
            cached: false,
          };
        }
      } catch {
        // Network restricted or HIBP unreachable -> fall back transparently to offline corpus
      }
    }

    const offlineBody = queryOfflineBreachRange(prefix);
    this.hibpPrefixCache.set(prefix, {
      body: offlineBody,
      source: 'offline-corpus',
      expiresAtMs: Date.now() + 5 * 60 * 1000,
    });

    return {
      prefix,
      source: 'offline-corpus',
      rangeText: offlineBody,
      cached: false,
    };
  }

  async listSecurityEvents(userId: string, limit = 100) {
    return this.db
      .select()
      .from(securityEvents)
      .where(eq(securityEvents.userId, userId))
      .orderBy(desc(securityEvents.createdAt))
      .limit(Math.min(250, Math.max(1, limit)));
  }

  async markAllEventsRead(userId: string) {
    await this.db
      .update(securityEvents)
      .set({ isRead: true })
      .where(eq(securityEvents.userId, userId));
    return { markedRead: true };
  }

  async recordHealthSnapshot(
    userId: string,
    body: z.infer<typeof RecordHealthSnapshotRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, body.vaultId, 'viewer');
    const [inserted] = await this.db
      .insert(healthSnapshots)
      .values({
        userId,
        vaultId: body.vaultId,
        score: body.score,
        totalItems: body.totalItems,
        weakCount: body.weakCount,
        reusedCount: body.reusedCount,
        exposedCount: body.exposedCount,
        oldCount: body.oldCount,
        incompleteCount: body.incompleteCount,
      })
      .returning();
    return inserted;
  }

  async listHealthSnapshots(userId: string) {
    return this.db
      .select()
      .from(healthSnapshots)
      .where(eq(healthSnapshots.userId, userId))
      .orderBy(desc(healthSnapshots.recordedAt))
      .limit(30);
  }

  async updatePreferences(
    userId: string,
    partialPrefs: Partial<z.infer<typeof UserPreferencesSchema>>
  ) {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user) throw new NotFoundException();

    const merged = UserPreferencesSchema.parse({
      ...user.preferences,
      ...partialPrefs,
      notifications: {
        ...(user.preferences?.notifications ?? {}),
        ...(partialPrefs.notifications ?? {}),
      },
    });

    await this.db
      .update(users)
      .set({ preferences: merged, updatedAt: new Date() })
      .where(eq(users.id, userId));

    return merged;
  }

  async updateDisplayName(userId: string, displayName: string) {
    await this.db
      .update(users)
      .set({ displayName: displayName.trim(), updatedAt: new Date() })
      .where(eq(users.id, userId));
    return { displayName: displayName.trim() };
  }

  async exportEncryptedAccountArchive(userId: string) {
    const profile = await this.authService.getCurrentProfile(userId);
    const userVaults = await this.db
      .select()
      .from(vaultMembers)
      .innerJoin(vaults, eq(vaultMembers.vaultId, vaults.id))
      .where(eq(vaultMembers.userId, userId));

    const vaultBundles = [];
    for (const v of userVaults) {
      const folders = await this.db
        .select()
        .from(vaultFolders)
        .where(eq(vaultFolders.vaultId, v.vaults.id));
      const items = await this.db
        .select()
        .from(vaultItems)
        .where(and(eq(vaultItems.vaultId, v.vaults.id), isNull(vaultItems.deletedAt)));
      vaultBundles.push({
        vault: v.vaults,
        membership: v.vault_members,
        folders,
        items,
      });
    }

    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'account.encrypted_export',
      severity: 'warning',
      description: 'Encrypted zero-knowledge account backup archive exported.',
      ipHash: '',
      userAgent: '',
    });

    return {
      format: 'rampart-encrypted-backup-v1',
      exportedAt: new Date().toISOString(),
      account: profile,
      vaults: vaultBundles,
    };
  }

  async deleteAccount(userId: string, currentAuthKeyHex: string) {
    const [user] = await this.db.select().from(users).where(eq(users.id, userId)).limit(1);
    if (!user || !verifyServerAuthVerifier(currentAuthKeyHex, user.authVerifierHash)) {
      throw new ForbiddenException({
        code: 'INVALID_CREDENTIALS',
        message: 'Master password confirmation failed; account was not deleted',
      });
    }

    // Cascade deletes vaults, items, revisions, attachments, sessions, devices, MFA, shares, events
    await this.db.delete(users).where(eq(users.id, userId));
    return { accountDeleted: true };
  }
}

@ApiTags('Security Intelligence, HIBP & Account Privacy')
@Controller('api/v1')
export class SecurityAndAccountController {
  constructor(
    private readonly service: SecurityAndAccountService,
    private readonly rateLimiter: RateLimiterService
  ) {}

  @Get('health')
  @ApiOperation({ summary: 'Operational health check (zero sensitive data)' })
  healthCheck() {
    return {
      status: 'ok',
      service: 'rampart-api',
      version: '1.0.0',
      timestamp: new Date().toISOString(),
    };
  }

  @Get('security/hibp/range/:prefix')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'k-Anonymity SHA-1 5-char prefix lookup (never accepts passwords or full hashes)' })
  async hibpRange(@Req() req: Request, @Param('prefix') prefix: string) {
    const ipHash = hashClientIp(req);
    this.rateLimiter.checkOrThrow(`hibp:${ipHash}`, 120, 60_000);
    return this.service.queryHibpRange(prefix);
  }

  @Get('security/events')
  @UseGuards(AuthGuard)
  async listEvents(@Req() req: Request, @Query('limit') limit?: string) {
    return this.service.listSecurityEvents(req.auth!.userId, limit ? Number(limit) : 100);
  }

  @Post('security/events/read-all')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  async markRead(@Req() req: Request) {
    return this.service.markAllEventsRead(req.auth!.userId);
  }

  @Post('security/health-snapshots')
  @UseGuards(AuthGuard)
  async recordSnapshot(
    @Req() req: Request,
    @Body(new ZodValidationPipe(RecordHealthSnapshotRequestSchema))
    body: z.infer<typeof RecordHealthSnapshotRequestSchema>
  ) {
    return this.service.recordHealthSnapshot(req.auth!.userId, body);
  }

  @Get('security/health-snapshots')
  @UseGuards(AuthGuard)
  async getSnapshots(@Req() req: Request) {
    return this.service.listHealthSnapshots(req.auth!.userId);
  }

  @Patch('users/preferences')
  @UseGuards(AuthGuard)
  async updatePreferences(
    @Req() req: Request,
    @Body(new ZodValidationPipe(UserPreferencesSchema.partial()))
    body: Partial<z.infer<typeof UserPreferencesSchema>>
  ) {
    return this.service.updatePreferences(req.auth!.userId, body);
  }

  @Patch('users/profile')
  @UseGuards(AuthGuard)
  async updateProfile(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ displayName: z.string().trim().min(1).max(120) })))
    body: { displayName: string }
  ) {
    return this.service.updateDisplayName(req.auth!.userId, body.displayName);
  }

  @Get('users/export')
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Export complete encrypted zero-knowledge account backup' })
  async exportAccount(@Req() req: Request) {
    return this.service.exportEncryptedAccountArchive(req.auth!.userId);
  }

  @Post('users/delete-account')
  @UseGuards(AuthGuard)
  @HttpCode(200)
  @ApiOperation({ summary: 'Permanently delete account and cascade-wipe all encrypted data' })
  async deleteAccount(
    @Req() req: Request,
    @Body(new ZodValidationPipe(z.object({ currentAuthKeyHex: HexString })))
    body: { currentAuthKeyHex: string }
  ) {
    return this.service.deleteAccount(req.auth!.userId, body.currentAuthKeyHex);
  }
}
