import {
  BadRequestException,
  Body,
  ConflictException,
  Controller,
  Delete,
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
import { computePublicKeyFingerprint } from '@rampart/crypto';
import {
  BulkItemsOperationRequestSchema,
  CipherEnvelopeV1Schema,
  CreateFolderRequestSchema,
  CreateVaultItemRequestSchema,
  CreateVaultRequestSchema,
  EmailSchema,
  InviteVaultMemberRequestSchema,
  UpdateVaultItemRequestSchema,
  UpdateVaultRequestSchema,
} from '@rampart/shared';
import { and, asc, desc, eq, gt, inArray, isNotNull, isNull } from 'drizzle-orm';
import type { Request } from 'express';
import { z } from 'zod';
import { AuthService } from '../auth/auth.service.js';
import { AuthGuard, VaultAccessService } from '../common/auth.guard.js';
import { ZodValidationPipe } from '../common/security.js';
import { DB_TOKEN, type RampartDatabase } from '../db/database.js';
import {
  users,
  vaultFolders,
  vaultItemRevisions,
  vaultItems,
  vaultMembers,
  vaults,
} from '../db/schema.js';

@Injectable()
export class VaultsService {
  constructor(
    @Inject(DB_TOKEN) private readonly db: RampartDatabase,
    private readonly access: VaultAccessService,
    private readonly authService: AuthService
  ) {}

  async listUserVaults(userId: string) {
    const rows = await this.db
      .select({
        id: vaults.id,
        ownerId: vaults.ownerId,
        vaultType: vaults.vaultType,
        encryptedMetadata: vaults.encryptedMetadata,
        keyVersion: vaults.keyVersion,
        revision: vaults.revision,
        autoLockMinutes: vaults.autoLockMinutes,
        isDefault: vaults.isDefault,
        createdAt: vaults.createdAt,
        updatedAt: vaults.updatedAt,
        role: vaultMembers.role,
        wrappedVaultKey: vaultMembers.wrappedVaultKey,
        ecdhVaultKeyGrant: vaultMembers.ecdhVaultKeyGrant,
      })
      .from(vaultMembers)
      .innerJoin(vaults, eq(vaultMembers.vaultId, vaults.id))
      .where(eq(vaultMembers.userId, userId))
      .orderBy(desc(vaults.isDefault), asc(vaults.createdAt));

    return rows;
  }

  async createVault(userId: string, body: z.infer<typeof CreateVaultRequestSchema>) {
    const [created] = await this.db
      .insert(vaults)
      .values({
        id: body.id,
        ownerId: userId,
        vaultType: body.vaultType,
        encryptedMetadata: body.encryptedMetadata,
        keyVersion: 1,
        revision: 1,
        autoLockMinutes: body.autoLockMinutes,
        isDefault: false,
      })
      .returning();

    await this.db.insert(vaultMembers).values({
      vaultId: body.id,
      userId,
      role: 'owner',
      wrappedVaultKey: body.wrappedVaultKey,
      keyVersion: 1,
    });

    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'vault.created',
      severity: 'info',
      description: `Created isolated '${body.vaultType}' vault (${body.id.slice(0, 8)}).`,
      ipHash: '',
      userAgent: '',
    });

    return created;
  }

  async updateVault(
    userId: string,
    vaultId: string,
    body: z.infer<typeof UpdateVaultRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'admin');

    const updates: Partial<typeof vaults.$inferInsert> = {
      updatedAt: new Date(),
    };
    if (body.encryptedMetadata) updates.encryptedMetadata = body.encryptedMetadata;
    if (body.autoLockMinutes !== undefined) updates.autoLockMinutes = body.autoLockMinutes;

    const [updated] = await this.db
      .update(vaults)
      .set(updates)
      .where(eq(vaults.id, vaultId))
      .returning();

    return updated;
  }

  async deleteVault(userId: string, vaultId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'owner');
    const [target] = await this.db.select().from(vaults).where(eq(vaults.id, vaultId)).limit(1);
    if (!target) throw new NotFoundException();
    if (target.isDefault) {
      throw new BadRequestException({
        code: 'CANNOT_DELETE_DEFAULT_VAULT',
        message: 'Your primary personal vault cannot be deleted while your account is active',
      });
    }
    await this.db.delete(vaults).where(eq(vaults.id, vaultId));
    await this.authService.recordSecurityEvent({
      userId,
      eventType: 'vault.deleted',
      severity: 'warning',
      description: `Deleted vault ${vaultId.slice(0, 8)} and all contained ciphertext.`,
      ipHash: '',
      userAgent: '',
    });
    return { deleted: true };
  }

  async lookupRecipientKeys(recipientEmailRaw: string) {
    const email = recipientEmailRaw.trim().toLowerCase();
    const [recipient] = await this.db
      .select({
        id: users.id,
        email: users.email,
        displayName: users.displayName,
        publicEncryptionKey: users.publicEncryptionKey,
        publicSigningKey: users.publicSigningKey,
      })
      .from(users)
      .where(eq(users.email, email))
      .limit(1);

    if (!recipient) {
      throw new NotFoundException({
        code: 'RECIPIENT_NOT_FOUND',
        message: 'No registered Rampart user found with that email address',
      });
    }

    return {
      ...recipient,
      safetyFingerprint: computePublicKeyFingerprint(
        recipient.publicEncryptionKey,
        recipient.publicSigningKey
      ),
    };
  }

  async inviteMember(
    actorId: string,
    vaultId: string,
    body: z.infer<typeof InviteVaultMemberRequestSchema>
  ) {
    await this.access.assertVaultRole(actorId, vaultId, 'admin');
    const recipient = await this.lookupRecipientKeys(body.recipientEmail);

    const existing = await this.db
      .select()
      .from(vaultMembers)
      .where(and(eq(vaultMembers.vaultId, vaultId), eq(vaultMembers.userId, recipient.id)))
      .limit(1);

    if (existing[0]) {
      throw new ConflictException({
        code: 'ALREADY_VAULT_MEMBER',
        message: 'User already has access to this vault',
      });
    }

    const [created] = await this.db
      .insert(vaultMembers)
      .values({
        vaultId,
        userId: recipient.id,
        role: body.role,
        ecdhVaultKeyGrant: body.ecdhWrappedVaultKey,
        keyVersion: 1,
      })
      .returning();

    await this.authService.recordSecurityEvent({
      userId: actorId,
      eventType: 'vault.member_added',
      severity: 'info',
      description: `Granted '${body.role}' access on vault ${vaultId.slice(0, 8)} to ${recipient.email}.`,
      ipHash: '',
      userAgent: '',
    });

    await this.authService.recordSecurityEvent({
      userId: recipient.id,
      eventType: 'vault.shared_with_you',
      severity: 'info',
      description: `You were granted '${body.role}' access to a shared vault.`,
      ipHash: '',
      userAgent: '',
    });

    return created;
  }

  async listMembers(actorId: string, vaultId: string) {
    await this.access.assertVaultRole(actorId, vaultId, 'viewer');
    return this.db
      .select({
        id: vaultMembers.id,
        userId: vaultMembers.userId,
        role: vaultMembers.role,
        email: users.email,
        displayName: users.displayName,
        publicSigningKey: users.publicSigningKey,
        createdAt: vaultMembers.createdAt,
      })
      .from(vaultMembers)
      .innerJoin(users, eq(vaultMembers.userId, users.id))
      .where(eq(vaultMembers.vaultId, vaultId));
  }

  async removeMember(actorId: string, vaultId: string, memberUserId: string) {
    await this.access.assertVaultRole(actorId, vaultId, 'admin');
    const [target] = await this.db
      .select()
      .from(vaultMembers)
      .where(and(eq(vaultMembers.vaultId, vaultId), eq(vaultMembers.userId, memberUserId)))
      .limit(1);
    if (!target) throw new NotFoundException();
    if (target.role === 'owner') {
      throw new BadRequestException({ code: 'CANNOT_REMOVE_OWNER', message: 'Cannot remove vault owner' });
    }
    await this.db.delete(vaultMembers).where(eq(vaultMembers.id, target.id));
    return { removed: true };
  }

  // Folders
  async listFolders(userId: string, vaultId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');
    return this.db
      .select()
      .from(vaultFolders)
      .where(eq(vaultFolders.vaultId, vaultId))
      .orderBy(asc(vaultFolders.createdAt));
  }

  async createFolder(
    userId: string,
    vaultId: string,
    body: z.infer<typeof CreateFolderRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    const [created] = await this.db
      .insert(vaultFolders)
      .values({
        id: body.id,
        vaultId,
        parentFolderId: body.parentFolderId,
        encryptedMetadata: body.encryptedMetadata,
      })
      .returning();
    return created;
  }

  async updateFolder(
    userId: string,
    vaultId: string,
    folderId: string,
    encryptedMetadata: z.infer<typeof CipherEnvelopeV1Schema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    const [updated] = await this.db
      .update(vaultFolders)
      .set({ encryptedMetadata, updatedAt: new Date() })
      .where(and(eq(vaultFolders.id, folderId), eq(vaultFolders.vaultId, vaultId)))
      .returning();
    if (!updated) throw new NotFoundException();
    return updated;
  }

  async deleteFolder(userId: string, vaultId: string, folderId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    await this.db
      .delete(vaultFolders)
      .where(and(eq(vaultFolders.id, folderId), eq(vaultFolders.vaultId, vaultId)));
    return { deleted: true };
  }

  // Vault Items + Optimistic Concurrency Sync
  async listItems(
    userId: string,
    vaultId: string,
    options: { includeTrash?: boolean; updatedSince?: string }
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');

    const predicates = [eq(vaultItems.vaultId, vaultId)];
    if (!options.includeTrash) {
      predicates.push(isNull(vaultItems.deletedAt));
    }
    if (options.updatedSince) {
      const sinceDate = new Date(options.updatedSince);
      if (!Number.isNaN(sinceDate.getTime())) {
        predicates.push(gt(vaultItems.updatedAt, sinceDate));
      }
    }

    const items = await this.db
      .select()
      .from(vaultItems)
      .where(and(...predicates))
      .orderBy(desc(vaultItems.isPinned), desc(vaultItems.updatedAt));

    return {
      items,
      syncedAt: new Date().toISOString(),
    };
  }

  async createItem(
    userId: string,
    vaultId: string,
    body: z.infer<typeof CreateVaultItemRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');

    // Idempotency deduplication for offline retry safety
    if (body.idempotencyKey) {
      const existingByIdem = await this.db
        .select()
        .from(vaultItems)
        .where(
          and(
            eq(vaultItems.vaultId, vaultId),
            eq(vaultItems.idempotencyKey, body.idempotencyKey)
          )
        )
        .limit(1);
      if (existingByIdem[0]) {
        return existingByIdem[0];
      }
    }

    const [created] = await this.db
      .insert(vaultItems)
      .values({
        id: body.id,
        vaultId,
        folderId: body.folderId,
        encryptedPayload: body.encryptedPayload,
        wrappedItemKey: body.wrappedItemKey,
        isFavorite: body.isFavorite,
        isPinned: body.isPinned,
        revision: 1,
        idempotencyKey: body.idempotencyKey ?? null,
        clientUpdatedAt: new Date(body.clientUpdatedAt),
      })
      .returning();

    await this.bumpVaultRevision(vaultId);
    return created;
  }

  async updateItem(
    userId: string,
    vaultId: string,
    itemId: string,
    body: z.infer<typeof UpdateVaultItemRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');

    const [current] = await this.db
      .select()
      .from(vaultItems)
      .where(and(eq(vaultItems.id, itemId), eq(vaultItems.vaultId, vaultId)))
      .limit(1);

    if (!current) {
      throw new NotFoundException({ code: 'ITEM_NOT_FOUND', message: 'Vault item not found' });
    }

    if (current.revision !== body.expectedRevision) {
      throw new ConflictException({
        code: 'SYNC_REVISION_CONFLICT',
        message:
          'This item was modified in another session. Resolve the conflict before saving so no secret is overwritten.',
        serverItem: current,
      });
    }

    // Archive prior ciphertext revision for lossless audit/history
    await this.db.insert(vaultItemRevisions).values({
      itemId: current.id,
      vaultId,
      revisionNumber: current.revision,
      encryptedPayload: current.encryptedPayload,
      wrappedItemKey: current.wrappedItemKey,
    });

    const nextRevision = current.revision + 1;
    const [updated] = await this.db
      .update(vaultItems)
      .set({
        folderId: body.folderId !== undefined ? body.folderId : current.folderId,
        encryptedPayload: body.encryptedPayload,
        wrappedItemKey: body.wrappedItemKey,
        isFavorite: body.isFavorite !== undefined ? body.isFavorite : current.isFavorite,
        isPinned: body.isPinned !== undefined ? body.isPinned : current.isPinned,
        revision: nextRevision,
        clientUpdatedAt: new Date(body.clientUpdatedAt),
        updatedAt: new Date(),
      })
      .where(
        and(
          eq(vaultItems.id, itemId),
          eq(vaultItems.vaultId, vaultId),
          eq(vaultItems.revision, body.expectedRevision)
        )
      )
      .returning();

    if (!updated) {
      const [latest] = await this.db
        .select()
        .from(vaultItems)
        .where(eq(vaultItems.id, itemId))
        .limit(1);
      throw new ConflictException({
        code: 'SYNC_REVISION_CONFLICT',
        message: 'Concurrent modification detected',
        serverItem: latest,
      });
    }

    await this.bumpVaultRevision(vaultId);
    return updated;
  }

  async touchItemAccess(userId: string, vaultId: string, itemId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');
    const [updated] = await this.db
      .update(vaultItems)
      .set({ lastAccessedAt: new Date() })
      .where(and(eq(vaultItems.id, itemId), eq(vaultItems.vaultId, vaultId)))
      .returning();
    if (!updated) throw new NotFoundException();
    return { lastAccessedAt: updated.lastAccessedAt };
  }

  async listItemRevisions(userId: string, vaultId: string, itemId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'viewer');
    return this.db
      .select()
      .from(vaultItemRevisions)
      .where(and(eq(vaultItemRevisions.vaultId, vaultId), eq(vaultItemRevisions.itemId, itemId)))
      .orderBy(desc(vaultItemRevisions.revisionNumber));
  }

  async softDeleteOrPermanentDeleteItem(
    userId: string,
    vaultId: string,
    itemId: string,
    permanent: boolean
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    if (permanent) {
      await this.db
        .delete(vaultItems)
        .where(and(eq(vaultItems.id, itemId), eq(vaultItems.vaultId, vaultId)));
    } else {
      await this.db
        .update(vaultItems)
        .set({ deletedAt: new Date(), updatedAt: new Date() })
        .where(and(eq(vaultItems.id, itemId), eq(vaultItems.vaultId, vaultId)));
    }
    await this.bumpVaultRevision(vaultId);
    return { deleted: true, permanent };
  }

  async bulkOperate(
    userId: string,
    vaultId: string,
    body: z.infer<typeof BulkItemsOperationRequestSchema>
  ) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    const now = new Date();
    const scope = and(eq(vaultItems.vaultId, vaultId), inArray(vaultItems.id, body.itemIds));

    switch (body.action) {
      case 'soft_delete':
        await this.db.update(vaultItems).set({ deletedAt: now, updatedAt: now }).where(scope);
        break;
      case 'restore':
        await this.db.update(vaultItems).set({ deletedAt: null, updatedAt: now }).where(scope);
        break;
      case 'permanent_delete':
        await this.db.delete(vaultItems).where(scope);
        break;
      case 'favorite':
        await this.db.update(vaultItems).set({ isFavorite: true, updatedAt: now }).where(scope);
        break;
      case 'unfavorite':
        await this.db.update(vaultItems).set({ isFavorite: false, updatedAt: now }).where(scope);
        break;
      case 'move_folder':
        await this.db
          .update(vaultItems)
          .set({ folderId: body.targetFolderId ?? null, updatedAt: now })
          .where(scope);
        break;
    }

    await this.bumpVaultRevision(vaultId);
    return { affectedIds: body.itemIds, action: body.action };
  }

  async emptyTrash(userId: string, vaultId: string) {
    await this.access.assertVaultRole(userId, vaultId, 'editor');
    await this.db
      .delete(vaultItems)
      .where(and(eq(vaultItems.vaultId, vaultId), isNotNull(vaultItems.deletedAt)));
    await this.bumpVaultRevision(vaultId);
    return { emptied: true };
  }

  private async bumpVaultRevision(vaultId: string): Promise<void> {
    const [v] = await this.db
      .select({ revision: vaults.revision })
      .from(vaults)
      .where(eq(vaults.id, vaultId))
      .limit(1);
    if (v) {
      await this.db
        .update(vaults)
        .set({ revision: v.revision + 1, updatedAt: new Date() })
        .where(eq(vaults.id, vaultId));
    }
  }
}

@ApiTags('Vaults, Folders & Encrypted Items')
@Controller('api/v1/vaults')
@UseGuards(AuthGuard)
export class VaultsController {
  constructor(private readonly vaultsService: VaultsService) {}

  @Get()
  @ApiOperation({ summary: 'List all vaults accessible to current user' })
  async listVaults(@Req() req: Request) {
    return this.vaultsService.listUserVaults(req.auth!.userId);
  }

  @Post()
  @ApiOperation({ summary: 'Create a new isolated encrypted vault' })
  async createVault(
    @Req() req: Request,
    @Body(new ZodValidationPipe(CreateVaultRequestSchema))
    body: z.infer<typeof CreateVaultRequestSchema>
  ) {
    return this.vaultsService.createVault(req.auth!.userId, body);
  }

  @Get('recipients/lookup')
  @ApiOperation({ summary: 'Lookup recipient public ECDH/ECDSA keys and safety fingerprint by email' })
  async lookupRecipient(
    @Query('email', new ZodValidationPipe(EmailSchema)) email: string
  ) {
    return this.vaultsService.lookupRecipientKeys(email);
  }

  @Patch(':vaultId')
  @ApiOperation({ summary: 'Update encrypted vault metadata or auto-lock interval' })
  async updateVault(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(UpdateVaultRequestSchema))
    body: z.infer<typeof UpdateVaultRequestSchema>
  ) {
    return this.vaultsService.updateVault(req.auth!.userId, vaultId, body);
  }

  @Delete(':vaultId')
  @ApiOperation({ summary: 'Delete a non-default vault' })
  async deleteVault(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string
  ) {
    return this.vaultsService.deleteVault(req.auth!.userId, vaultId);
  }

  @Get(':vaultId/members')
  @ApiOperation({ summary: 'List members of a vault' })
  async listMembers(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string
  ) {
    return this.vaultsService.listMembers(req.auth!.userId, vaultId);
  }

  @Post(':vaultId/members')
  @ApiOperation({ summary: 'Grant ECDH-sealed vault key access to another user' })
  async inviteMember(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(InviteVaultMemberRequestSchema))
    body: z.infer<typeof InviteVaultMemberRequestSchema>
  ) {
    return this.vaultsService.inviteMember(req.auth!.userId, vaultId, body);
  }

  @Delete(':vaultId/members/:memberUserId')
  @ApiOperation({ summary: 'Revoke vault membership' })
  async removeMember(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('memberUserId', new ZodValidationPipe(z.string().uuid())) memberUserId: string
  ) {
    return this.vaultsService.removeMember(req.auth!.userId, vaultId, memberUserId);
  }

  // Folders
  @Get(':vaultId/folders')
  async listFolders(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string
  ) {
    return this.vaultsService.listFolders(req.auth!.userId, vaultId);
  }

  @Post(':vaultId/folders')
  async createFolder(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(CreateFolderRequestSchema))
    body: z.infer<typeof CreateFolderRequestSchema>
  ) {
    return this.vaultsService.createFolder(req.auth!.userId, vaultId, body);
  }

  @Patch(':vaultId/folders/:folderId')
  async updateFolder(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('folderId', new ZodValidationPipe(z.string().uuid())) folderId: string,
    @Body(new ZodValidationPipe(z.object({ encryptedMetadata: CipherEnvelopeV1Schema })))
    body: { encryptedMetadata: z.infer<typeof CipherEnvelopeV1Schema> }
  ) {
    return this.vaultsService.updateFolder(
      req.auth!.userId,
      vaultId,
      folderId,
      body.encryptedMetadata
    );
  }

  @Delete(':vaultId/folders/:folderId')
  async deleteFolder(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('folderId', new ZodValidationPipe(z.string().uuid())) folderId: string
  ) {
    return this.vaultsService.deleteFolder(req.auth!.userId, vaultId, folderId);
  }

  // Items & Sync
  @Get(':vaultId/items')
  @ApiOperation({ summary: 'List or delta-sync encrypted vault items' })
  async listItems(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Query('includeTrash') includeTrash?: string,
    @Query('updatedSince') updatedSince?: string
  ) {
    return this.vaultsService.listItems(req.auth!.userId, vaultId, {
      includeTrash: includeTrash === 'true',
      updatedSince,
    });
  }

  @Post(':vaultId/items')
  @ApiOperation({ summary: 'Create encrypted vault item with idempotency protection' })
  async createItem(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(CreateVaultItemRequestSchema))
    body: z.infer<typeof CreateVaultItemRequestSchema>
  ) {
    return this.vaultsService.createItem(req.auth!.userId, vaultId, body);
  }

  @Post(':vaultId/items/bulk')
  @HttpCode(200)
  @ApiOperation({ summary: 'Perform bulk item operations (move, favorite, trash, restore, delete)' })
  async bulkOperate(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Body(new ZodValidationPipe(BulkItemsOperationRequestSchema))
    body: z.infer<typeof BulkItemsOperationRequestSchema>
  ) {
    return this.vaultsService.bulkOperate(req.auth!.userId, vaultId, body);
  }

  @Delete(':vaultId/trash')
  @ApiOperation({ summary: 'Permanently delete all trashed items in vault' })
  async emptyTrash(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string
  ) {
    return this.vaultsService.emptyTrash(req.auth!.userId, vaultId);
  }

  @Patch(':vaultId/items/:itemId')
  @ApiOperation({ summary: 'Update encrypted item with optimistic concurrency check (409 on conflict)' })
  async updateItem(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('itemId', new ZodValidationPipe(z.string().uuid())) itemId: string,
    @Body(new ZodValidationPipe(UpdateVaultItemRequestSchema))
    body: z.infer<typeof UpdateVaultItemRequestSchema>
  ) {
    return this.vaultsService.updateItem(req.auth!.userId, vaultId, itemId, body);
  }

  @Post(':vaultId/items/:itemId/access')
  @HttpCode(200)
  @ApiOperation({ summary: 'Record recent access timestamp for an item' })
  async touchAccess(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('itemId', new ZodValidationPipe(z.string().uuid())) itemId: string
  ) {
    return this.vaultsService.touchItemAccess(req.auth!.userId, vaultId, itemId);
  }

  @Get(':vaultId/items/:itemId/revisions')
  @ApiOperation({ summary: 'Fetch encrypted historical revisions of an item' })
  async listRevisions(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('itemId', new ZodValidationPipe(z.string().uuid())) itemId: string
  ) {
    return this.vaultsService.listItemRevisions(req.auth!.userId, vaultId, itemId);
  }

  @Delete(':vaultId/items/:itemId')
  @ApiOperation({ summary: 'Soft-delete (trash) or permanently erase an encrypted item' })
  async deleteItem(
    @Req() req: Request,
    @Param('vaultId', new ZodValidationPipe(z.string().uuid())) vaultId: string,
    @Param('itemId', new ZodValidationPipe(z.string().uuid())) itemId: string,
    @Query('permanent') permanent?: string
  ) {
    return this.vaultsService.softDeleteOrPermanentDeleteItem(
      req.auth!.userId,
      vaultId,
      itemId,
      permanent === 'true'
    );
  }
}
