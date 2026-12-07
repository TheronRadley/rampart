import { CanActivate, ExecutionContext, ForbiddenException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import { and, eq } from 'drizzle-orm';
import { DB_TOKEN, type RampartDatabase } from '../db/database.js';
import { vaultMembers } from '../db/schema.js';
import { authenticateRequest } from './security.js';

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(@Inject(DB_TOKEN) private readonly db: RampartDatabase) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    req.auth = await authenticateRequest(this.db, req);
    return true;
  }
}

export type VaultRole = 'owner' | 'admin' | 'editor' | 'viewer';

const ROLE_WEIGHT: Record<VaultRole, number> = {
  viewer: 1,
  editor: 2,
  admin: 3,
  owner: 4,
};

@Injectable()
export class VaultAccessService {
  constructor(@Inject(DB_TOKEN) private readonly db: RampartDatabase) {}

  async assertVaultRole(userId: string, vaultId: string, minimumRole: VaultRole): Promise<VaultRole> {
    const rows = await this.db
      .select({ role: vaultMembers.role })
      .from(vaultMembers)
      .where(and(eq(vaultMembers.vaultId, vaultId), eq(vaultMembers.userId, userId)))
      .limit(1);

    const membership = rows[0];
    if (!membership) {
      // Uniform 404 prevents leaking whether another user's vault UUID exists (IDOR defense)
      throw new NotFoundException({
        code: 'VAULT_NOT_FOUND',
        message: 'Vault not found or access denied',
      });
    }

    const actualRole = membership.role as VaultRole;
    if ((ROLE_WEIGHT[actualRole] ?? 0) < ROLE_WEIGHT[minimumRole]) {
      throw new ForbiddenException({
        code: 'INSUFFICIENT_VAULT_PERMISSIONS',
        message: `Requires at least '${minimumRole}' role on this vault`,
      });
    }

    return actualRole;
  }
}
