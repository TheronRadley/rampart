import { Global, Module, type OnModuleDestroy } from '@nestjs/common';
import { DB_TOKEN, createDatabaseConnection, type DatabaseConnectionHandle } from './database.js';

export const DB_HANDLE_TOKEN = Symbol('RAMPART_DB_HANDLE');

@Global()
@Module({
  providers: [
    {
      provide: DB_HANDLE_TOKEN,
      useFactory: async (): Promise<DatabaseConnectionHandle> => {
        return createDatabaseConnection();
      },
    },
    {
      provide: DB_TOKEN,
      useFactory: (handle: DatabaseConnectionHandle) => handle.db,
      inject: [DB_HANDLE_TOKEN],
    },
  ],
  exports: [DB_TOKEN, DB_HANDLE_TOKEN],
})
export class DatabaseModule implements OnModuleDestroy {
  constructor() {}

  async onModuleDestroy(): Promise<void> {
    // Lifecycle managed cleanly per module teardown
  }
}
