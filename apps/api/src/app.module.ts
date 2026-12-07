import { Module } from '@nestjs/common';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { AuthGuard, VaultAccessService } from './common/auth.guard.js';
import { RateLimiterService } from './common/security.js';
import { DatabaseModule } from './db/database.module.js';
import {
  AttachmentsController,
  AttachmentsService,
  EmergencyController,
  EmergencyService,
  SecurityAndAccountController,
  SecurityAndAccountService,
  SharingController,
  SharingService,
} from './security/features.module.js';
import { VaultsController, VaultsService } from './vaults/vaults.module.js';

@Module({
  imports: [DatabaseModule],
  controllers: [
    AuthController,
    VaultsController,
    AttachmentsController,
    SharingController,
    EmergencyController,
    SecurityAndAccountController,
  ],
  providers: [
    RateLimiterService,
    AuthGuard,
    VaultAccessService,
    AuthService,
    VaultsService,
    AttachmentsService,
    SharingService,
    EmergencyService,
    SecurityAndAccountService,
  ],
  exports: [AuthService, VaultsService, RateLimiterService],
})
export class AppModule {}
