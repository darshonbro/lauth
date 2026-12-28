import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../types';

interface RateLimitRequest {
  mode?: 'standard' | 'check_lockout' | 'record_failure';
  limit?: number;
  windowSeconds?: number;
}

interface PersistedIpState {
  timestamps: number[];
  strikes: number;
  blockedUntilMs: number;
}

const FLUSH_EVERY_N_WRITES = 10;
const ALARM_FLUSH_DELAY_MS = 15_000;

export class IpLimiter extends DurableObject<Env> {
  private stateCache: PersistedIpState | null = null;
  private dirtyWrites = 0;

  private async loadState(): Promise<PersistedIpState> {
    if (this.stateCache) return this.stateCache;
    const saved = await this.ctx.storage.get<PersistedIpState>('ip_state');
    this.stateCache = saved ?? { timestamps: [], strikes: 0, blockedUntilMs: 0 };
    return this.stateCache;
  }

  private async flushState(immediate: boolean): Promise<void> {
    if (!this.stateCache) return;
    if (immediate) {
      this.dirtyWrites = 0;
      await this.ctx.storage.put('ip_state', this.stateCache);
      return;
    }

    this.dirtyWrites++;
    if (this.dirtyWrites >= FLUSH_EVERY_N_WRITES) {
      this.dirtyWrites = 0;
      await this.ctx.storage.put('ip_state', this.stateCache);
    } else if (typeof this.ctx.storage.setAlarm === 'function') {
      await this.ctx.storage.setAlarm(Date.now() + ALARM_FLUSH_DELAY_MS);
    }
  }

  async alarm(): Promise<void> {
    if (this.stateCache && this.dirtyWrites > 0) {
      this.dirtyWrites = 0;
      await this.ctx.storage.put('ip_state', this.stateCache);
    }
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    let mode: 'standard' | 'check_lockout' | 'record_failure' = 'standard';
    let limit = 30;
    let windowSeconds = 60;
    try {
      const body = (await request.json()) as RateLimitRequest;
      if (body.mode === 'check_lockout' || body.mode === 'record_failure') mode = body.mode;
      if (body.limit && body.limit > 0) limit = body.limit;
      if (body.windowSeconds && body.windowSeconds > 0) windowSeconds = body.windowSeconds;
    } catch {
      // use defaults
    }

    const st = await this.loadState();
    const now = Date.now();

    // Check active lockout window
    if (st.blockedUntilMs > now) {
      const retryAfter = Math.max(1, Math.ceil((st.blockedUntilMs - now) / 1000));
      return Response.json(
        { allowed: false, remaining: 0, retry_after: retryAfter, strikes: st.strikes },
        { status: 429 }
      );
    }

    if (mode === 'check_lockout') {
      return Response.json({ allowed: true, remaining: limit, retry_after: 0 });
    }

    const cutoff = now - windowSeconds * 1000;
    st.timestamps = st.timestamps.filter((t) => t > cutoff);

    if (st.timestamps.length >= limit) {
      st.strikes = Math.min(10, st.strikes + 1);
      const penaltySec = Math.min(600, windowSeconds * st.strikes);
      st.blockedUntilMs = now + penaltySec * 1000;
      // Always persist lockouts immediately
      await this.flushState(true);
      return Response.json(
        { allowed: false, remaining: 0, retry_after: penaltySec, strikes: st.strikes },
        { status: 429 }
      );
    }

    let criticalChange = false;
    if (st.strikes > 0 && st.timestamps.length === 0) {
      st.strikes = Math.max(0, st.strikes - 1);
      criticalChange = true;
    }

    st.timestamps.push(now);
    // Record failures immediately if threshold reached on this failure
    if (mode === 'record_failure' && st.timestamps.length >= limit) {
      st.strikes = Math.min(10, st.strikes + 1);
      const penaltySec = Math.min(600, windowSeconds * st.strikes);
      st.blockedUntilMs = now + penaltySec * 1000;
      await this.flushState(true);
      return Response.json(
        { allowed: false, remaining: 0, retry_after: penaltySec, strikes: st.strikes },
        { status: 429 }
      );
    }

    await this.flushState(criticalChange || mode === 'record_failure');

    return Response.json({
      allowed: true,
      remaining: Math.max(0, limit - st.timestamps.length),
      retry_after: 0,
    });
  }
}
