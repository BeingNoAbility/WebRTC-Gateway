declare const __APP_VERSION__: string;

declare interface P2PGwWorkerConfig {
  currentOrigin?: string;
  backendOrigin?: string;
}

declare var __P2P_GW_PORTAL_ORIGINS__: readonly string[] | undefined;
declare var __P2P_GW_PATCH_URL__: string | undefined;
declare var __P2P_GW_WORKER_ESM_PATCH_URL__: string | undefined;
declare var __P2P_GW_BOOT__: unknown;
declare var __P2P_GW_WORKER_CFG__: P2PGwWorkerConfig | undefined;
declare var __P2P_GW_ESM_PATCH__: boolean | undefined;
declare var __P2P_GW_CHILD_BRIDGE__: unknown;
declare var __P2P_GW_PATCH_INSTALLED__: boolean | undefined;
