/**
 * Portal Internationalization (ZH / EN)
 * - Uses safe `replaceAll` (immune to RegExp `$&` injection).
 * - Deduplicated listener subscription with clean unsubscribe.
 * - Syncs `<html lang>` and maps technical transport/auth/bridge errors into plain-language copy.
 */

import { loadSavedLang, saveLang } from './core/config';

export type Lang = 'zh' | 'en';

export interface LocalizedNotice {
  title: string;
  desc: string;
  techDetail?: string;
  showSettings?: boolean;
  showRetry?: boolean;
  isError?: boolean;
}

const DICT: Record<Lang, Record<string, string>> = {
  zh: {
    'app.title': 'WebRTC Gateway',
    'landing.subtitle': '无需安装客户端，通过浏览器加密直连你的内网服务',
    'landing.nodePlaceholder': '输入目标节点 ID（如 homeserver）',
    'landing.nodeAria': '目标节点 ID',
    'landing.connect': '连接节点',
    'landing.langToggle': 'EN',
    'landing.invalidNode': '节点 ID 无效（仅允许小写字母、数字、点或连字符，且不能以 sbx- 开头）',
    'status.idle': '未连接',
    'status.connecting': '正在连接…',
    'status.waiting': '等待内网节点上线…',
    'status.authenticating': '正在验证身份…',
    'status.auth_required': '需要访问密码',
    'status.connected': '已加密直连',
    'status.connectedRelay': '已加密中继',
    'status.disconnected': '连接已断开',
    'status.error': '连接异常',
    'stage.connectingTitle': '正在建立加密直连…',
    'stage.connectingSignaling': '正在联系信令服务器寻找你的内网节点。',
    'stage.connectingWebrtc': '已找到内网节点，正在建立浏览器与内网的端到端加密通道…',
    'stage.waitingTitle': '等待内网节点上线…',
    'stage.waitingDesc': '节点「{node}」当前离线。请确认内网机器上的 Agent 正在运行，上线后会自动连接。',
    'stage.authTitle': '正在验证访问凭据…',
    'stage.authDesc': '正在端到端加密通道内校验你的访问权限，请稍候。',
    'stage.authRequiredDesc': '请在弹窗中输入节点「{node}」的访问密码。',
    'stage.errorTitle': '暂时无法连接',
    'stage.securityErrorTitle': '安全校验失败，已拦截连接',
    'stage.securityErrorDesc': '端到端安全校验未通过（DTLS 证书指纹、Ed25519 签名、SPAKE2+ 双向确认或身份密钥校验异常）。出于安全原因已拦截连接，请先核对下方技术详情再重试。',
    'stage.rateLimitedTitle': '验证失败次数过多',
    'stage.offerRateLimitedTitle': '连接尝试过于频繁',
    'stage.rateLimitedDesc': '当前网络短时间内尝试次数过多，已被暂时限流，请稍后再试。',
    'stage.rateLimitedDescWithSec': '当前网络短时间内验证失败次数过多，已被暂时锁定，请约 {sec} 秒后再试。',
    'stage.agentBusyTitle': '内网节点当前繁忙',
    'stage.agentBusyDesc': '内网节点当前并发连接已满，请稍候片刻后点击重试。',
    'stage.disconnectedTitle': '连接已断开',
    'stage.disconnectedDesc': '与内网节点的加密连接已中断，可以点击重试重新连接。',
    'stage.natTimeoutDesc': '未能直接打通双方网络（常见于公司网络或 4G/5G 严格 NAT）。可点击重试，或在「网络设置」中配置自建 TURN 中继。',
    'stage.turnReloginDesc': '你开启了「强制 TURN 中继」，刷新页面后出于安全原因已清空 TURN 密码。请打开「网络设置」重新输入 TURN 密码。',
    'stage.swUnsupportedTitle': '当前浏览器不支持安全沙箱',
    'stage.swUnsupportedDesc': '当前浏览器未开启 Service Worker 或处于非 HTTPS 环境（常见于微信/内置浏览器或隐私模式）。请使用 Chrome、Edge、Safari 或 Firefox 通过 HTTPS 打开此链接。',
    'stage.swDeniedTitle': '浏览器阻止了隔离沙箱',
    'stage.swDeniedDesc': '当前浏览器拒绝了跨站 Service Worker 权限（部分精简版或高隐私策略浏览器会拦截）。请允许站点数据权限，或改用官方 Chrome / Edge / Safari / Firefox 打开。',
    'stage.swTimeoutTitle': '隔离沙箱初始化超时',
    'stage.swTimeoutDesc': '浏览器沙箱长时间未响应，可能被隐私策略拦截或网络中断。请点击重试，或检查浏览器站点权限设置。',
    'stage.swAttachTitle': '隔离沙箱启动失败',
    'stage.swAttachDesc': '浏览器隔离沙箱未能正常启动，请点击重试，或检查浏览器站点数据与 Service Worker 权限。',
    'stage.capErrorTitle': '分享链接不可用',
    'stage.capabilityUnsupportedTitle': '当前环境不支持加密直连',
    'stage.capabilityUnsupportedDesc': '请使用现代浏览器（Chrome、Edge、Safari、Firefox）并通过 HTTPS（或本机 localhost）访问此页面。',
    'stage.retry': '重试连接',
    'stage.settings': '网络设置',
    'stage.backHome': '返回首页',
    'stage.techDetails': '技术详情',
    'banner.sameSite': '单域名模式（适合个人自用；多服务或多访客建议使用双域名隔离）',
    'banner.fixedSandbox': '固定沙箱模式（多标签共享同一沙箱源，适合自用；多服务建议使用通配符沙箱域名）',
    'banner.dismiss': '关闭提示条（本次会话）',
    'banner.downloadStarted': '文件下载已开始：{name}，请在浏览器下载列表中查看（刷新页面可重新下载）',
    'banner.coiRequired': '该应用需要开启浏览器的多线程隔离模式（SharedArrayBuffer）。点击「切换至隔离模式」将重载页面并需重新输入一次网关访问密码（应用 Cookie 会自动续用）。',
    'banner.coiRequiredCap': '该应用需要多线程隔离模式，请联系分享链接的管理员在 Agent 开启跨源隔离后重新打开链接。',
    'banner.coiSwitchBtn': '切换至隔离模式',
    'pill.share': '分享链接',
    'pill.settings': '网络设置',
    'pill.reconnect': '重新连接',
    'pill.resetSandbox': '重置节点沙箱',
    'pill.diagnostics': '诊断详情',
    'pill.clearLogs': '清空日志',
    'pill.keyVerified': '身份已校验',
    'pill.node': '节点',
    'pill.role': '身份',
    'pill.role.owner': '管理员',
    'pill.role.capability': '分享访客',
    'pill.role.public': '公开访客',
    'pill.tier2SameSite': '单域名模式',
    'pill.tier2Fixed': '固定沙箱模式',
    'pill.streams': '活跃流',
    'pill.lanes': '通道',
    'pill.minimize': '最小化',
    'pill.restore': '点击恢复状态胶囊，可拖动移动',
    'pill.hide': '隐藏悬浮球',
    'pill.hideTitle': '本次会话隐藏悬浮球（刷新页面即可恢复）',
    'pill.dragHint': '可拖动移动位置，点击展开面板',
    'auth.title': '输入访问密码',
    'auth.desc': '请输入节点「{node}」的访问密码（密码仅在端到端加密通道内校验，信令服务器看不到你的密码）：',
    'auth.placeholder': '输入访问密码',
    'auth.submit': '验证并连接',
    'auth.verifying': '正在验证…',
    'auth.cancel': '取消',
    'auth.capReloadHint': '使用临时分享链接？出于安全考虑，打开后地址栏中的临时令牌会被自动清除；刷新页面后请重新打开分享者发送的原始链接。',
    'auth.capReloadHintEmphasized': '检测到此标签页此前通过临时分享链接访问：刷新后地址栏中的临时令牌已被清除，无需输入主密码，请直接重新打开分享者发送的原始链接。',
    'auth.wrongPassword': '访问密码不正确，请检查后重试。',
    'auth.capExpired': '此临时分享链接已过期，请联系分享者重新生成链接。',
    'auth.capRevoked': '此临时分享链接已被管理员撤销，无法继续访问。',
    'auth.capRevokedOrFull': '此临时分享链接已被管理员撤销，或已达到同时访问人数上限。',
    'auth.capMaxConns': '此分享链接已达到同时访问人数上限，请稍后再试。',
    'auth.capInvalid': '分享链接无效或已被损坏，请重新复制完整链接。',
    'auth.capReopenNote': '为防令牌残留，地址栏中的临时令牌已自动清除；如需重试请重新打开原始分享链接（直接刷新将进入管理员密码登录）。',
    'auth.rateLimited': '验证失败次数过多，请等待 {sec} 秒后重试。',
    'tofu.title': '警告：节点身份密钥已发生变化',
    'tofu.pinnedDesc': '链接中绑定的节点身份指纹与当前服务器不匹配，连接已强制拦截。请联系发给你链接的管理员确认，切勿继续访问。',
    'tofu.tofuDesc': '此节点的身份指纹与上次访问时不一致！如果你并未重装或更换内网 Agent 的密钥，请立即停止访问，可能存在网络劫持。',
    'tofu.expected': '预期指纹',
    'tofu.actual': '当前指纹',
    'tofu.resetBtn': '确认是我本人更换了密钥，重置信任并重连',
    'tofu.closeBtn': '断开并返回',
    'share.title': '创建临时分享链接',
    'share.desc': '生成一个限时、限路径的访客链接。对方打开即可直接访问，无需知道你的主密码，你也可以随时撤销。',
    'share.ttl': '有效期',
    'share.ttl15m': '15 分钟',
    'share.ttl1h': '1 小时',
    'share.ttl24h': '24 小时',
    'share.ttl7d': '7 天',
    'share.pathPrefix': '允许访问的路径前缀',
    'share.readonly': '仅只读（不允许提交表单或修改数据）',
    'share.maxConns': '最大同时访问数',
    'share.mintBtn': '生成分享链接',
    'share.copyBtn': '复制链接',
    'share.copied': '已复制',
    'share.qrAria': '临时分享链接二维码',
    'share.qrCaption': '手机扫码即可直接打开临时分享链接',
    'share.qrTooLong': '此链接长度超出二维码容量，请直接复制上方链接。',
    'share.activeList': '已创建的分享链接',
    'share.permReadonly': '只读',
    'share.permReadWrite': '读写',
    'share.activeConns': '当前连接 {cur}/{max}',
    'share.expiresAt': '过期：{time}',
    'share.revoke': '撤销',
    'share.revoked': '已撤销',
    'share.empty': '暂无已创建的分享链接',
    'settings.title': '网络与中继设置',
    'settings.stun': '自定义 STUN 服务器（逗号分隔，留空使用默认）',
    'settings.turnUrl': '自建 TURN 中继地址（如 turn:turn.example.com:3478?transport=udp）',
    'settings.turnUser': 'TURN 用户名',
    'settings.turnPass': 'TURN 密码（仅存内存，刷新后清空）',
    'settings.relayOnly': '强制仅走 TURN 中继（严格网络排障用）',
    'settings.relayNeedsTurn': '开启强制 TURN 中继前，请同时填写有效的 TURN 地址、用户名和密码',
    'settings.turnIncompleteCreds': '填写 TURN 地址时必须同时填写用户名和密码',
    'settings.turnCredsNeedUrl': '填写 TURN 用户名或密码时必须同时提供有效的 TURN 地址',
    'settings.lang': '界面语言',
    'settings.save': '保存并应用',
    'settings.close': '关闭',
    'common.error': '操作失败',
  },
  en: {
    'app.title': 'WebRTC Gateway',
    'landing.subtitle': 'Direct end-to-end encrypted access to intranet web apps — no client needed',
    'landing.nodePlaceholder': 'Enter target Node ID (e.g. homeserver)',
    'landing.nodeAria': 'Target Node ID',
    'landing.connect': 'Connect',
    'landing.langToggle': '中文',
    'landing.invalidNode': 'Invalid Node ID (lowercase letters, digits, dots or hyphens; cannot start with sbx-)',
    'status.idle': 'Idle',
    'status.connecting': 'Connecting...',
    'status.waiting': 'Waiting for node...',
    'status.authenticating': 'Verifying access...',
    'status.auth_required': 'Password Required',
    'status.connected': 'Connected (E2E)',
    'status.connectedRelay': 'Connected (Relay)',
    'status.disconnected': 'Disconnected',
    'status.error': 'Connection Error',
    'stage.connectingTitle': 'Establishing Encrypted Connection...',
    'stage.connectingSignaling': 'Contacting the signaling server to locate your intranet node.',
    'stage.connectingWebrtc': 'Node found — establishing a direct end-to-end encrypted tunnel...',
    'stage.waitingTitle': 'Waiting for Node to Come Online...',
    'stage.waitingDesc': 'Node "{node}" is currently offline. Check that the intranet Agent is running; this page will connect automatically once it comes online.',
    'stage.authTitle': 'Verifying Access...',
    'stage.authDesc': 'Checking your credentials inside the end-to-end encrypted tunnel.',
    'stage.authRequiredDesc': 'Enter the access password for node "{node}" in the prompt.',
    'stage.errorTitle': 'Unable to Connect',
    'stage.securityErrorTitle': 'Security Verification Failed — Connection Blocked',
    'stage.securityErrorDesc': 'End-to-end cryptographic verification failed (DTLS certificate fingerprint, Ed25519 signature, SPAKE2+ mutual confirmation, or identity key verification). The connection was blocked for safety — review technical details before retrying.',
    'stage.rateLimitedTitle': 'Too Many Failed Attempts',
    'stage.offerRateLimitedTitle': 'Too Many Connection Attempts',
    'stage.rateLimitedDesc': 'Too many recent connection attempts from this network. Access is temporarily rate-limited — please wait a moment and try again.',
    'stage.rateLimitedDescWithSec': 'Too many failed authentication attempts from this network. Access is temporarily locked — please try again in about {sec}s.',
    'stage.agentBusyTitle': 'Node Currently Busy',
    'stage.agentBusyDesc': 'The intranet node is currently at capacity. Please wait a moment and click Retry.',
    'stage.disconnectedTitle': 'Connection Disconnected',
    'stage.disconnectedDesc': 'The encrypted connection to your intranet node was interrupted. Click Retry to reconnect.',
    'stage.natTimeoutDesc': 'Direct P2P connection could not be established (common on strict corporate or 4G/5G NATs). Try again, or configure a self-hosted TURN relay in Network Settings.',
    'stage.turnReloginDesc': 'TURN Relay Only mode is enabled, and TURN passwords are cleared on page reload for safety. Open Network Settings and re-enter your TURN password.',
    'stage.swUnsupportedTitle': 'Browser Sandbox Not Supported',
    'stage.swUnsupportedDesc': 'Service Workers or HTTPS are unavailable in this browser (common in in-app browsers or private mode). Please open this link over HTTPS in Chrome, Edge, Safari, or Firefox.',
    'stage.swDeniedTitle': 'Browser Blocked the Isolation Sandbox',
    'stage.swDeniedDesc': 'This browser blocked cross-site Service Worker registration. Allow site data permissions for this site or open the link in standard Chrome, Edge, Safari, or Firefox.',
    'stage.swTimeoutTitle': 'Sandbox Initialization Timed Out',
    'stage.swTimeoutDesc': 'The browser isolation sandbox did not respond in time. Click Retry, or check whether site data / Service Workers are blocked.',
    'stage.swAttachTitle': 'Sandbox Initialization Failed',
    'stage.swAttachDesc': 'The browser isolation sandbox failed to start. Click Retry, or check that site data and Service Workers are allowed.',
    'stage.capErrorTitle': 'Share Link Unavailable',
    'stage.capabilityUnsupportedTitle': 'Browser Environment Not Supported',
    'stage.capabilityUnsupportedDesc': 'Please open this page over HTTPS (or localhost) using a modern browser such as Chrome, Edge, Safari, or Firefox.',
    'stage.retry': 'Retry',
    'stage.settings': 'Network Settings',
    'stage.backHome': 'Back to Home',
    'stage.techDetails': 'Technical details',
    'banner.sameSite': 'Single-domain mode (best for personal use; use two domains for multi-app/guest isolation)',
    'banner.fixedSandbox': 'Fixed sandbox mode (tabs share one sandbox origin; use a wildcard sandbox domain for full isolation)',
    'banner.dismiss': 'Dismiss banner for this session',
    'banner.downloadStarted': 'Download started: {name} — check your browser downloads (reload to download again)',
    'banner.coiRequired': 'This app requires browser Cross-Origin Isolation (SharedArrayBuffer). Clicking "Enable Isolated Mode" reloads the page and asks for the gateway password once (app cookies auto-resume).',
    'banner.coiRequiredCap': 'This app requires Cross-Origin Isolation. Ask the link owner to enable it on the Agent and reopen this link.',
    'banner.coiSwitchBtn': 'Enable Isolated Mode',
    'pill.share': 'Share Link',
    'pill.settings': 'Network Settings',
    'pill.reconnect': 'Reconnect',
    'pill.resetSandbox': 'Reset Sandbox',
    'pill.diagnostics': 'Diagnostics',
    'pill.clearLogs': 'Clear',
    'pill.keyVerified': 'Identity Verified',
    'pill.node': 'Node',
    'pill.role': 'Role',
    'pill.role.owner': 'Owner',
    'pill.role.capability': 'Share Guest',
    'pill.role.public': 'Public Guest',
    'pill.tier2SameSite': 'Single-Domain Mode',
    'pill.tier2Fixed': 'Fixed Sandbox Mode',
    'pill.streams': 'Streams',
    'pill.lanes': 'lanes',
    'pill.minimize': 'Minimize',
    'pill.restore': 'Click to restore status pill (draggable)',
    'pill.hide': 'Hide HUD',
    'pill.hideTitle': 'Hide floating HUD for this session (reload page to restore)',
    'pill.dragHint': 'Drag to move, click to toggle status drawer',
    'auth.title': 'Enter Access Password',
    'auth.desc': 'Enter the access password for node "{node}" (verified inside the encrypted tunnel; the signaling server never sees your password):',
    'auth.placeholder': 'Access password',
    'auth.submit': 'Verify & Connect',
    'auth.verifying': 'Verifying...',
    'auth.cancel': 'Cancel',
    'auth.capReloadHint': 'Using a temporary share link? The token is cleared from the address bar after opening for safety — reopen the original share link instead of refreshing.',
    'auth.capReloadHintEmphasized': 'This tab previously used a temporary share link whose token was cleared from the address bar on reload. You do not need the owner password — reopen the original share link.',
    'auth.wrongPassword': 'Incorrect access password. Please try again.',
    'auth.capExpired': 'This share link has expired. Ask the owner for a new link.',
    'auth.capRevoked': 'This share link has been revoked by the owner.',
    'auth.capRevokedOrFull': 'This share link has been revoked or has reached its concurrent visitor limit.',
    'auth.capMaxConns': 'This share link has reached its concurrent visitor limit. Please try again later.',
    'auth.capInvalid': 'This share link is invalid or incomplete. Please reopen the original link.',
    'auth.capReopenNote': 'For security, the temporary token was automatically cleared from the address bar; to retry, reopen the original share link (refreshing falls back to owner password login).',
    'auth.rateLimited': 'Too many failed attempts. Please retry in {sec}s.',
    'tofu.title': 'Warning: Node Identity Key Changed',
    'tofu.pinnedDesc': 'The identity key pinned in this link does not match the remote node, so the connection was blocked. Confirm with the link owner before proceeding.',
    'tofu.tofuDesc': 'This node presented a different identity key than on your previous visit. Unless you intentionally rotated or reinstalled the Agent key, stop immediately.',
    'tofu.expected': 'Expected Fingerprint',
    'tofu.actual': 'Received Fingerprint',
    'tofu.resetBtn': 'I intentionally rotated the key — Reset Trust & Reconnect',
    'tofu.closeBtn': 'Disconnect & Return',
    'share.title': 'Create Temporary Share Link',
    'share.desc': 'Create a time-limited, path-scoped visitor link. Guests can access without your main password, and you can revoke it anytime.',
    'share.ttl': 'Expires In',
    'share.ttl15m': '15 minutes',
    'share.ttl1h': '1 hour',
    'share.ttl24h': '24 hours',
    'share.ttl7d': '7 days',
    'share.pathPrefix': 'Allowed Path Prefix',
    'share.readonly': 'Read-Only (blocks form submits and modifications)',
    'share.maxConns': 'Max Concurrent Visitors',
    'share.mintBtn': 'Generate Share Link',
    'share.copyBtn': 'Copy Link',
    'share.copied': 'Copied',
    'share.qrAria': 'QR code for temporary share link',
    'share.qrCaption': 'Scan with a phone camera to open this share link directly',
    'share.qrTooLong': 'This link exceeds QR capacity — copy the link above instead.',
    'share.activeList': 'Active Share Links',
    'share.permReadonly': 'Read-Only',
    'share.permReadWrite': 'Read/Write',
    'share.activeConns': 'Active {cur}/{max}',
    'share.expiresAt': 'Expires: {time}',
    'share.revoke': 'Revoke',
    'share.revoked': 'Revoked',
    'share.empty': 'No active share links',
    'settings.title': 'Network & Relay Settings',
    'settings.stun': 'Custom STUN Servers (comma-separated; leave blank for defaults)',
    'settings.turnUrl': 'Self-Hosted TURN URI (e.g. turn:turn.example.com:3478?transport=udp)',
    'settings.turnUser': 'TURN Username',
    'settings.turnPass': 'TURN Password (kept in memory only, cleared on reload)',
    'settings.relayOnly': 'Force TURN Relay Only (for strict NAT troubleshooting)',
    'settings.relayNeedsTurn': 'Enter a valid TURN URI, username, and password before enabling TURN Relay Only mode',
    'settings.turnIncompleteCreds': 'TURN URI requires both a username and password',
    'settings.turnCredsNeedUrl': 'TURN username or password also requires a valid TURN URI',
    'settings.lang': 'Language',
    'settings.save': 'Save & Apply',
    'settings.close': 'Close',
    'common.error': 'Operation failed',
  },
};

let currentLang: Lang = loadSavedLang();
const listeners = new Set<(lang: Lang) => void>();

function syncDocumentLang(lang: Lang): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  }
}

syncDocumentLang(currentLang);

export function getLang(): Lang {
  return currentLang;
}

export function setLang(lang: Lang): void {
  if (lang === currentLang) return;
  currentLang = lang;
  saveLang(lang);
  syncDocumentLang(lang);
  for (const fn of listeners) {
    try {
      fn(lang);
    } catch {
      // ignore
    }
  }
}

export function subscribeLang(fn: (lang: Lang) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function t(key: string, params?: Record<string, string | number>): string {
  const table = DICT[currentLang] || DICT.en;
  let str = table[key] ?? DICT.en[key] ?? key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

const SECURITY_VERIFICATION_ERROR_RE =
  /DTLS certificate|signed Agent fingerprint|Answer public key does not match|Ed25519|SPAKE2\+|Auth role downgrade|TOFU|identity key mismatch|AUTH_CHALLENGE|AUTH_RESULT/i;

function isSecurityVerificationError(detail: string): boolean {
  return SECURITY_VERIFICATION_ERROR_RE.test(detail);
}

/**
 * Maps internal English PeerSession status details into plain-language localized UI notices,
 * keeping exact diagnostic strings available for collapsible technical details and logs.
 */
export function localizeStatusNotice(status: string, nodeId: string, rawDetail?: string): LocalizedNotice {
  const detail = (rawDetail || '').trim();
  if (status === 'connecting') {
    const isWebrtc = /webrtc|p2p|negotiating|tunnel/i.test(detail);
    return {
      title: t('stage.connectingTitle'),
      desc: isWebrtc ? t('stage.connectingWebrtc') : t('stage.connectingSignaling'),
      techDetail: detail || undefined,
    };
  }
  if (status === 'waiting') {
    return {
      title: t('stage.waitingTitle'),
      desc: t('stage.waitingDesc', { node: nodeId }),
      techDetail: detail || undefined,
    };
  }
  if (status === 'authenticating') {
    return {
      title: t('stage.authTitle'),
      desc: t('stage.authDesc'),
      techDetail: detail || undefined,
    };
  }
  if (status === 'auth_required') {
    return {
      title: t('status.auth_required'),
      desc: t('stage.authRequiredDesc', { node: nodeId }),
    };
  }
  if (status === 'disconnected') {
    return localizeDisconnectReason(detail);
  }
  if (status === 'error') {
    const rlMatch = /^\[(RATE_LIMITED|OFFER_RATE_LIMITED)\]/i.exec(detail);
    if (rlMatch) {
      const code = rlMatch[1].toUpperCase();
      const m = /retry after (\d+)s/i.exec(detail);
      const rawSec = m ? Number.parseInt(m[1], 10) : 0;
      const sec = Number.isSafeInteger(rawSec) && rawSec > 0 && rawSec <= 86400 ? rawSec : 0;
      const isAuthLockout = code === 'RATE_LIMITED' && sec > 0;
      return {
        title: isAuthLockout ? t('stage.rateLimitedTitle') : t('stage.offerRateLimitedTitle'),
        desc: isAuthLockout ? t('stage.rateLimitedDescWithSec', { sec }) : t('stage.rateLimitedDesc'),
        techDetail: detail,
        showRetry: true,
        isError: true,
      };
    }
    if (/^\[AGENT_BUSY\]/i.test(detail)) {
      return {
        title: t('stage.agentBusyTitle'),
        desc: t('stage.agentBusyDesc'),
        techDetail: detail,
        showRetry: true,
        isError: true,
      };
    }
    if (/TURN Relay Only requires re-entering/i.test(detail)) {
      return {
        title: t('stage.errorTitle'),
        desc: t('stage.turnReloginDesc'),
        techDetail: detail,
        showSettings: true,
        showRetry: true,
        isError: true,
      };
    }
    if (isSecurityVerificationError(detail)) {
      return {
        title: t('stage.securityErrorTitle'),
        desc: t('stage.securityErrorDesc'),
        techDetail: detail,
        showRetry: true,
        isError: true,
      };
    }
    if (/WebRTC handshake timed out|ICE/i.test(detail)) {
      return {
        title: t('stage.errorTitle'),
        desc: t('stage.natTimeoutDesc'),
        techDetail: detail,
        showSettings: true,
        showRetry: true,
        isError: true,
      };
    }
    return {
      title: t('stage.errorTitle'),
      desc: t('stage.disconnectedDesc'),
      techDetail: detail || undefined,
      showRetry: true,
      isError: true,
    };
  }
  return {
    title: t(`status.${status}`),
    desc: detail || '',
  };
}

function withCapReopenGuidance(summary: string, append: boolean): string {
  if (!append) return summary;
  const note = t('auth.capReopenNote');
  return currentLang === 'zh' ? `${summary}${note}` : `${summary} ${note}`;
}

export function localizeAuthError(
  code: string,
  rawMessage: string,
  retryAfterSec?: number,
  isCap = false
): { summary: string; detail?: string } {
  const normCode = (code || '').toUpperCase();
  const raw = (rawMessage || '').trim();
  if (normCode === 'RATE_LIMITED' && retryAfterSec) {
    return {
      summary: withCapReopenGuidance(t('auth.rateLimited', { sec: retryAfterSec }), isCap),
      detail: raw || undefined,
    };
  }
  if (normCode === 'CAP_REVOKED_OR_FULL' || (/revoked/i.test(raw) && /max_conns|limit/i.test(raw))) {
    return {
      summary: withCapReopenGuidance(t('auth.capRevokedOrFull'), true),
      detail: raw || undefined,
    };
  }
  if (/revoked/i.test(raw) || normCode === 'CAP_REVOKED') {
    return {
      summary: withCapReopenGuidance(t('auth.capRevoked'), true),
      detail: raw || undefined,
    };
  }
  if (/expired/i.test(raw) || normCode === 'CAP_EXPIRED') {
    return {
      summary: withCapReopenGuidance(t('auth.capExpired'), true),
      detail: raw || undefined,
    };
  }
  if (/max_conns|limit/i.test(raw)) {
    return {
      summary: withCapReopenGuidance(t('auth.capMaxConns'), true),
      detail: raw || undefined,
    };
  }
  if (isCap || normCode === 'CAP_INVALID') {
    return {
      summary: withCapReopenGuidance(t('auth.capInvalid'), true),
      detail: raw || undefined,
    };
  }
  if (normCode === 'AUTH_FAILED' || /invalid access password|password|auth failed/i.test(raw)) {
    return { summary: t('auth.wrongPassword'), detail: raw || undefined };
  }
  return { summary: raw || t('common.error') };
}

export function localizeBridgeError(code: string, rawDetail?: string): LocalizedNotice {
  if (code === 'SW_UNSUPPORTED') {
    return {
      title: t('stage.swUnsupportedTitle'),
      desc: t('stage.swUnsupportedDesc'),
      techDetail: rawDetail || undefined,
      showRetry: false,
      isError: true,
    };
  }
  if (code === 'SW_DENIED') {
    return {
      title: t('stage.swDeniedTitle'),
      desc: t('stage.swDeniedDesc'),
      techDetail: rawDetail || undefined,
      showRetry: true,
      isError: true,
    };
  }
  if (code === 'SW_TIMEOUT') {
    return {
      title: t('stage.swTimeoutTitle'),
      desc: t('stage.swTimeoutDesc'),
      techDetail: rawDetail || undefined,
      showRetry: true,
      isError: true,
    };
  }
  return {
    title: t('stage.swAttachTitle'),
    desc: t('stage.swAttachDesc'),
    techDetail: rawDetail || undefined,
    showRetry: true,
    isError: true,
  };
}

export function localizeDisconnectReason(reason: string): LocalizedNotice {
  const detail = (reason || '').trim();
  if (isSecurityVerificationError(detail)) {
    return {
      title: t('stage.securityErrorTitle'),
      desc: t('stage.securityErrorDesc'),
      techDetail: detail,
      showRetry: true,
      isError: true,
    };
  }
  if (/ICE/i.test(detail)) {
    return {
      title: t('stage.disconnectedTitle'),
      desc: t('stage.natTimeoutDesc'),
      techDetail: detail,
      showSettings: true,
      showRetry: true,
      isError: true,
    };
  }
  return {
    title: t('stage.disconnectedTitle'),
    desc: t('stage.disconnectedDesc'),
    techDetail: detail || undefined,
    showRetry: true,
    isError: true,
  };
}
