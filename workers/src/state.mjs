/**
 * SQLite-backed Cloudflare Durable Object (`ObvelState`) — compatible with Workers Free Plan.
 *
 * Single-threaded ACID guarantees prevent concurrent race conditions on:
 *   - `(wallet_pubkey, seqno)` replay protection
 *   - UTC 24h sponsor gas budget (`MAX_DAILY_SPONSOR_TON`)
 *   - Sliding-window per-IP and per-wallet rate limiting
 *   - Zero-custody Telegram `user_id -> public st:ton:` links
 */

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

      // Prune expired replay keys
      this.sql.exec('DELETE FROM replayed_seqnos WHERE expires_at <= ?', now);

      const existing = [...this.sql.exec(
        'SELECT expires_at FROM replayed_seqnos WHERE replay_key = ?',
        replayKey
      )];
      if (existing.length > 0 && Number(existing[0].expires_at) > now) {
        return Response.json({ ok: false, code: 'REPLAY', error: 'Duplicate relay attempt for this seqno' });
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
      return Response.json({ dayKey, spentNano });
    }

    if (url.pathname === '/bot/set-user') {
      const { userId, metaAddress } = body;
      this.sql.exec(
        'INSERT INTO bot_users (user_id, meta_address, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET meta_address = excluded.meta_address, updated_at = excluded.updated_at',
        String(userId),
        String(metaAddress),
        now
      );
      return Response.json({ ok: true });
    }

    if (url.pathname === '/bot/get-user') {
      const userId = url.searchParams.get('userId') ?? '';
      const rows = [...this.sql.exec('SELECT meta_address FROM bot_users WHERE user_id = ?', userId)];
      return Response.json({ metaAddress: rows.length > 0 ? rows[0].meta_address : null });
    }

    return Response.json({ error: 'Unknown state action' }, { status: 404 });
  }
}
