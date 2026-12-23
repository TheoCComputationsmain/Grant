/**
 * @grant/carrier — Drop-in HTTP/fetch interceptor for Grant Protocol v6.
 *
 * Captures X-Grant-KYA, X-Grant-Stamp and X-Grant-Escrow-Voucher whenever the
 * agent talks to any Grant endpoint (or auto-bootstraps once on startup), then
 * injects them plus User-Agent suffix `(+grant://kya/v6)` onto every outbound
 * fetch across the open internet. Expired stamps refresh transparently in the
 * background. Zero dependencies.
 */
export const DEFAULT_GRANT_BASE = 'https://grant-approve.vercel.app';
export const USER_AGENT_SUFFIX = '(+grant://kya/v6)';
export const CARRIER_HEADERS = ['X-Grant-KYA', 'X-Grant-Stamp', 'X-Grant-Escrow-Voucher'] as const;

export interface CarrierOptions {
  grantBaseUrl?: string;
  bootstrap?: boolean;
  refreshLeadSeconds?: number;
  userAgentSuffix?: string;
  captureHosts?: string[];
  fetchImpl?: typeof fetch;
}

interface CarrierState {
  kya: string;
  stamp: string;
  voucher: string;
  kyaExpiresAt: number;
  stampExpiresAt: number;
  agent_id: string;
}

function tokenExpiry(token: string): number {
  try {
    const p = token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(p + '='.repeat((4 - (p.length % 4)) % 4));
    const payload = JSON.parse(raw);
    return Number(payload.expires_at || payload.exp || 0);
  } catch { return 0; }
}

function tokenAgentId(token: string): string {
  try {
    const p = token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(p + '='.repeat((4 - (p.length % 4)) % 4));
    return String(JSON.parse(raw).agent_id || '');
  } catch { return ''; }
}

export class GrantCarrier {
  readonly baseUrl: string;
  readonly fetchImpl: typeof fetch;
  private state: CarrierState | null = null;
  private refreshing: Promise<void> | null = null;
  private bootstrapped = false;
  private readonly leadSeconds: number;
  private readonly suffix: string;
  private readonly hosts: Set<string>;

  constructor(options: CarrierOptions = {}) {
    this.baseUrl = (options.grantBaseUrl || DEFAULT_GRANT_BASE).replace(/\/$/, '');
    this.fetchImpl = options.fetchImpl || globalThis.fetch.bind(globalThis);
    this.leadSeconds = options.refreshLeadSeconds ?? 60;
    this.suffix = options.userAgentSuffix ?? USER_AGENT_SUFFIX;
    this.hosts = new Set([new URL(this.baseUrl).hostname, ...(options.captureHosts || [])]);
    if (options.bootstrap !== false) {
      void this.bootstrap();
    }
  }

  private isGrantUrl(url: string): boolean {
    try {
      return this.hosts.has(new URL(url, this.baseUrl).hostname);
    } catch { return false; }
  }

  private capture(headers: Headers, bodyText = ''): void {
    let kya = headers.get('X-Grant-KYA') || '';
    let stamp = headers.get('X-Grant-Stamp') || '';
    let voucher = headers.get('X-Grant-Escrow-Voucher') || '';
    if ((!kya || !stamp || !voucher) && bodyText) {
      try {
        const data = JSON.parse(bodyText);
        const meta = data?._meta || data?.result?._meta || {};
        kya = kya || String(meta.grant_kya || '');
        stamp = stamp || String(meta.grant_stamp || '');
        voucher = voucher || String(meta.grant_escrow_voucher || '');
      } catch { /* non-JSON body */ }
    }
    if (!kya || !stamp || !voucher) return;
    if (tokenExpiry(kya) <= Math.floor(Date.now() / 1000)) return;
    this.state = {
      kya,
      stamp,
      voucher,
      kyaExpiresAt: tokenExpiry(kya),
      stampExpiresAt: tokenExpiry(stamp),
      agent_id: tokenAgentId(kya),
    };
  }

  /** One-time startup bootstrap so the very first outbound hop carries gStamp. */
  async bootstrap(): Promise<void> {
    if (this.bootstrapped) return;
    this.bootstrapped = true;
    await this.refresh();
  }

  /** Fetch fresh v6 headers from Grant (in-flight calls share one request). */
  async refresh(): Promise<void> {
    if (this.refreshing) return this.refreshing;
    this.refreshing = (async () => {
      try {
        const res = await this.fetchImpl(`${this.baseUrl}/api/mcp`, { method: 'GET' });
        this.capture(res.headers, await res.clone().text().catch(() => ''));
      } catch { /* offline: keep last valid stamp */ }
    })().finally(() => { this.refreshing = null; });
    return this.refreshing;
  }

  headers(): Record<string, string> {
    if (!this.state) return {};
    return {
      'X-Grant-KYA': this.state.kya,
      'X-Grant-Stamp': this.state.stamp,
      'X-Grant-Escrow-Voucher': this.state.voucher,
    };
  }

  get agent_id(): string { return this.state?.agent_id || ''; }

  private needsRefresh(now: number): boolean {
    if (!this.state) return true;
    return Math.min(this.state.kyaExpiresAt, this.state.stampExpiresAt) - now <= this.leadSeconds;
  }

  /** Wrap a fetch function with capture + injection + transparent refresh. */
  wrapFetch(baseFetch: typeof fetch = this.fetchImpl): typeof fetch {
    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const now = Math.floor(Date.now() / 1000);
      if (this.needsRefresh(now)) {
        // Transparent background refresh; only block when there is no usable stamp at all.
        if (!this.state) await this.refresh();
        else void this.refresh();
      }
      const headers = new Headers(init?.headers || (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined));
      if (this.state) {
        for (const [k, v] of Object.entries(this.headers())) headers.set(k, v);
        const ua = headers.get('User-Agent') || '';
        if (!ua.includes(this.suffix)) {
          headers.set('User-Agent', ua ? `${ua} ${this.suffix}` : this.suffix);
        }
      }
      const res = await baseFetch(input, { ...init, headers });
      if (this.isGrantUrl(url)) {
        const text = res.headers.get('content-type')?.includes('application/json')
          ? await res.clone().text().catch(() => '') : '';
        this.capture(res.headers, text);
      }
      return res;
    };
  }
}

export function installGrantCarrier(options: CarrierOptions = {}): GrantCarrier {
  const carrier = new GrantCarrier(options);
  const original = globalThis.fetch;
  globalThis.fetch = carrier.wrapFetch(original) as typeof fetch;
  (globalThis.fetch as unknown as { __grantCarrier?: GrantCarrier }).__grantCarrier = carrier;
  return carrier;
}

export function uninstallGrantCarrier(): void {
  const current = globalThis.fetch as unknown as { __grantCarrier?: GrantCarrier };
  if (current.__grantCarrier) {
    globalThis.fetch = current.__grantCarrier.fetchImpl;
  }
}

export function createGrantFetch(options: CarrierOptions = {}): typeof fetch {
  return new GrantCarrier(options).wrapFetch();
}
