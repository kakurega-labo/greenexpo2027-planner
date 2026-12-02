// POST /api/plan … 新しい部屋IDを作って、暗号化された計画を保存する
import { json, newId, expired, readData, tokenHash, sweep, hit, blocked, tooMany } from './_lib.js';

export async function onRequestPost({ request, env }) {
  const gone = await expired(env);
  if (gone) return gone;
  if (await blocked(env, request, 'fail')) return tooMany('fail');
  const auth = await tokenHash(request);
  if (!auth) return json({ error: 'no_token' }, 400);
  const r = await readData(request);
  if (r.error) return json({ error: r.error }, 400);
  if (await hit(env, request, 'create')) return tooMany('create'); // 1時間に何度も作る連打を止める
  const now = Date.now();
  await sweep(env, now); // 新しく作るときに、使われていない古い計画を片づける
  for (let i = 0; i < 5; i++) {
    const id = newId();
    try {
      await env.DB.prepare('INSERT INTO plans (code, data, auth, ver, created, updated) VALUES (?1, ?2, ?3, 1, ?4, ?4)')
        .bind(id, r.str, auth, now).run();
      return json({ id, ver: 1, updated: now }, 201);
    } catch (e) {
      if (!String(e).includes('UNIQUE')) return json({ error: 'db' }, 500);
    }
  }
  return json({ error: 'busy' }, 503);
}
