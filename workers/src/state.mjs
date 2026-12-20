/**
 * SQLite-backed Cloudflare Durable Object (`ObvelState`) — compatible with Workers Free Plan.
 *
 * Single-threaded ACID guarantees prevent concurrent race conditions on:
 *   - `(wallet_pubkey, seqno)` replay protection
 *   - UTC 24h sponsor gas budget (`MAX_DAILY_SPONSOR_TON`)
 *   - Sliding-window per-IP and per-wallet rate limiting
 *   - Zero-custody Telegram `user_id -> public st:ton:` links & `@handle` directory
 *   - Zero-custody watched public invoice addresses for instant Telegram payment alerts
 */

const MAX_WATCHED_PER_USER = 16;
const WATCH_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

function utcDayKey(nowMs = Date.now()) {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export class ObvelState {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this._initialized = false;
  }

  _ensureSchema() {
    if (this._initialized) return;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS bot_users (
        user_id TEXT PRIMARY KEY,
        meta_address TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS handles (
        handle TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        meta_address TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_handles_user ON handles(user_id);
      CREATE TABLE IF NOT EXISTS watched_addresses (
        user_id TEXT NOT NULL,
        address TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        last_ton_nano TEXT NOT NULL DEFAULT '0',
        last_usdt_micro TEXT NOT NULL DEFAULT '0',
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, address)
      );
      CREATE INDEX IF NOT EXISTS idx_watched_updated ON watched_addresses(updated_at);
      CREATE TABLE IF NOT EXISTS replayed_seqnos (
        replay_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS daily_gas (
        day_key TEXT PRIMARY KEY,
        spent_nano TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rate_hits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bucket_key TEXT NOT NULL,
        ts INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_hits_bucket_ts ON rate_hits(bucket_key, ts);
    `);
    this._initialized = true;
  }

  async fetch(request) {
    this._ensureSchema();
    const url = new URL(request.url);
    const body = request.method === 'POST' ? await request.json() : {};
    const now = Date.now();

    if (url.pathname === '/rate-limit') {
      const { bucketKey, maxHits, windowMs } = body;
      const cutoff = now - Number(windowMs);
      this.sql.exec('DELETE FROM rate_hits WHERE bucket_key = ? AND ts < ?', bucketKey, cutoff);
      const countRow = this.sql
        .exec('SELECT COUNT(*) AS cnt FROM rate_hits WHERE bucket_key = ?', bucketKey)
        .one();
      if (Number(countRow.cnt) >= Number(maxHits)) {
        return Response.json({ allowed: false });
      }
      this.sql.exec('INSERT INTO rate_hits (bucket_key, ts) VALUES (?, ?)', bucketKey, now);
      return Response.json({ allowed: true });
    }

    if (url.pathname === '/reserve-relay') {
      const { replayKey, validUntilMs, gasNano, maxDailyNano } = body;
      const dayKey = utcDayKey(now);
      const cost = BigInt(gasNano);
      const cap = BigInt(maxDailyNano);

      this.sql.exec('DELETE FROM replayed_seqnos WHERE expires_at <= ?', now);

      const existing = [
        ...this.sql.exec('SELECT expires_at FROM replayed_seqnos WHERE replay_key = ?', replayKey),
      ];
      if (existing.length > 0 && Number(existing[0].expires_at) > now) {
        return Response.json({
          ok: false,
          code: 'REPLAY',
          error: 'Duplicate relay attempt for this seqno',
        });
      }

      const dayRows = [...this.sql.exec('SELECT spent_nano FROM daily_gas WHERE day_key = ?', dayKey)];
      const spent = dayRows.length > 0 ? BigInt(dayRows[0].spent_nano) : 0n;
      if (spent + cost > cap) {
        return Response.json({
          ok: false,
          code: 'DAILY_CAP',
          error: 'Daily relayer gas budget reached; try again later.',
        });
      }

      const nextSpent = (spent + cost).toString();
      this.sql.exec(
        'INSERT INTO daily_gas (day_key, spent_nano) VALUES (?, ?) ON CONFLICT(day_key) DO UPDATE SET spent_nano = excluded.spent_nano',
        dayKey,
        nextSpent
      );
      this.sql.exec(
        'INSERT INTO replayed_seqnos (replay_key, expires_at) VALUES (?, ?) ON CONFLICT(replay_key) DO UPDATE SET expires_at = excluded.expires_at',
        replayKey,
        Number(validUntilMs)
      );
      return Response.json({ ok: true, spentNano: nextSpent, dayKey });
    }

    if (url.pathname === '/rollback-relay') {
      const { replayKey, gasNano, dayKey } = body;
      const key = dayKey || utcDayKey(now);
      const cost = BigInt(gasNano);
      this.sql.exec('DELETE FROM replayed_seqnos WHERE replay_key = ?', replayKey);
      const dayRows = [...this.sql.exec('SELECT spent_nano FROM daily_gas WHERE day_key = ?', key)];
      if (dayRows.length > 0) {
        const spent = BigInt(dayRows[0].spent_nano);
        const reverted = spent > cost ? spent - cost : 0n;
        this.sql.exec('UPDATE daily_gas SET spent_nano = ? WHERE day_key = ?', reverted.toString(), key);
      }
      return Response.json({ ok: true });
    }

    if (url.pathname === '/stats') {
      const dayKey = utcDayKey(now);
      const dayRows = [...this.sql.exec('SELECT spent_nano FROM daily_gas WHERE day_key = ?', dayKey)];
      const spentNano = dayRows.length > 0 ? dayRows[0].spent_nano : '0';
      const watchRow = this.sql.exec('SELECT COUNT(*) AS cnt FROM watched_addresses').one();
      const handleRow = this.sql.exec('SELECT COUNT(*) AS cnt FROM handles').one();
      return Response.json({
        dayKey,
        spentNano,
        watchedCount: Number(watchRow?.cnt ?? 0),
        handleCount: Number(handleRow?.cnt ?? 0),
      });
    }

    if (url.pathname === '/bot/set-user') {
      const { userId, metaAddress, username } = body;
      const uid = String(userId);
      this.sql.exec(
        'INSERT INTO bot_users (user_id, meta_address, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET meta_address = excluded.meta_address, updated_at = excluded.updated_at',
        uid,
        String(metaAddress),
        now
      );
      // Automatically bind the user's Telegram @username as a short Obvel handle if unclaimed or already theirs
      const cleanHandle = String(username ?? '')
        .trim()
        .replace(/^@/, '')
        .toLowerCase();
      if (/^[a-z0-9_]{3,24}$/.test(cleanHandle)) {
        const existing = [...this.sql.exec('SELECT user_id FROM handles WHERE handle = ?', cleanHandle)];
        if (existing.length === 0 || existing[0].user_id === uid) {
          this.sql.exec(
            'INSERT INTO handles (handle, user_id, meta_address, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(handle) DO UPDATE SET meta_address = excluded.meta_address, updated_at = excluded.updated_at',
            cleanHandle,
            uid,
            String(metaAddress),
            now
          );
        }
      }
      return Response.json({ ok: true });
    }

    if (url.pathname === '/bot/get-user') {
      const userId = url.searchParams.get('userId') ?? '';
      const rows = [...this.sql.exec('SELECT meta_address FROM bot_users WHERE user_id = ?', userId)];
      return Response.json({ metaAddress: rows.length > 0 ? rows[0].meta_address : null });
    }

    if (url.pathname === '/handles/claim') {
      const uid = String(body.userId ?? '');
      const clean = String(body.handle ?? '')
        .trim()
        .replace(/^@/, '')
        .toLowerCase();
      const metaAddress = String(body.metaAddress ?? '').trim();
      if (!/^[a-z0-9_]{3,24}$/.test(clean)) {
        return Response.json({ ok: false, error: 'Handle must be 3–24 chars (a-z, 0-9, _).' });
      }
      const existing = [...this.sql.exec('SELECT user_id FROM handles WHERE handle = ?', clean)];
      if (existing.length > 0 && existing[0].user_id !== uid) {
        return Response.json({ ok: false, error: 'Handle is already claimed.' });
      }
      // Replace any previous handle owned by this user so 1 user = 1 handle
      this.sql.exec('DELETE FROM handles WHERE user_id = ? AND handle != ?', uid, clean);
      this.sql.exec(
        'INSERT INTO handles (handle, user_id, meta_address, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(handle) DO UPDATE SET meta_address = excluded.meta_address, updated_at = excluded.updated_at',
        clean,
        uid,
        metaAddress,
        now
      );
      return Response.json({ ok: true, handle: clean });
    }

    if (url.pathname === '/handles/get') {
      const clean = (url.searchParams.get('handle') ?? '')
        .trim()
        .replace(/^@/, '')
        .toLowerCase();
      const rows = [
        ...this.sql.exec('SELECT handle, meta_address FROM handles WHERE handle = ?', clean),
      ];
      if (rows.length === 0) return Response.json({ found: false });
      return Response.json({
        found: true,
        handle: rows[0].handle,
        metaAddress: rows[0].meta_address,
      });
    }

    if (url.pathname === '/alerts/watch') {
      const uid = String(body.userId ?? '');
      const entries = Array.isArray(body.entries) ? body.entries : [];
      for (const e of entries.slice(0, MAX_WATCHED_PER_USER)) {
        const addr = String(e.address ?? '').trim();
        if (!addr) continue;
        const label = String(e.label ?? '').slice(0, 40);
        const initTon = String(e.lastTonNano ?? '0');
        const initUsdt = String(e.lastUsdtMicro ?? '0');
        this.sql.exec(
          'INSERT INTO watched_addresses (user_id, address, label, last_ton_nano, last_usdt_micro, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, address) DO UPDATE SET label = CASE WHEN excluded.label != \'\' THEN excluded.label ELSE watched_addresses.label END, updated_at = excluded.updated_at',
          uid,
          addr,
          label,
          initTon,
          initUsdt,
          now
        );
      }
      // Keep only the newest MAX_WATCHED_PER_USER addresses per user
      const rows = [
        ...this.sql.exec(
          'SELECT address FROM watched_addresses WHERE user_id = ? ORDER BY updated_at DESC',
          uid
        ),
      ];
      for (const extra of rows.slice(MAX_WATCHED_PER_USER)) {
        this.sql.exec(
          'DELETE FROM watched_addresses WHERE user_id = ? AND address = ?',
          uid,
          extra.address
        );
      }
      return Response.json({ ok: true, count: Math.min(rows.length, MAX_WATCHED_PER_USER) });
    }

    if (url.pathname === '/alerts/clear') {
      const uid = String(body.userId ?? '');
      this.sql.exec('DELETE FROM watched_addresses WHERE user_id = ?', uid);
      return Response.json({ ok: true });
    }

    if (url.pathname === '/alerts/list') {
      const cutoff = now - WATCH_TTL_MS;
      this.sql.exec('DELETE FROM watched_addresses WHERE updated_at < ?', cutoff);
      const limit = Math.min(Number(url.searchParams.get('limit') ?? '40'), 100);
      const rows = [
        ...this.sql.exec(
          'SELECT user_id, address, label, last_ton_nano, last_usdt_micro FROM watched_addresses ORDER BY updated_at DESC LIMIT ?',
          limit
        ),
      ];
      return Response.json({ items: rows });
    }

    if (url.pathname === '/alerts/update-balance') {
      const { userId, address, lastTonNano, lastUsdtMicro } = body;
      this.sql.exec(
        'UPDATE watched_addresses SET last_ton_nano = ?, last_usdt_micro = ?, updated_at = ? WHERE user_id = ? AND address = ?',
        String(lastTonNano),
        String(lastUsdtMicro),
        now,
        String(userId),
        String(address)
      );
      return Response.json({ ok: true });
    }

    return Response.json({ error: 'Unknown state action' }, { status: 404 });
  }
}
