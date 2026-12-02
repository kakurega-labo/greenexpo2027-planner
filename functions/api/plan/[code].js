// GET    /api/plan/:id … 暗号化された計画を返す（開いたことも「最終利用」として記録）
// PUT    /api/plan/:id … 暗号化された計画を更新する（ver が一致したときだけ。ずれていたら 409 で最新を返す）
// DELETE /api/plan/:id … 共有データを削除する（全員の共有が終わる）
// どれも、合言葉の鍵から作ったトークン（x-plan-token）が一致しないと「見つからない」と返す
import { json, normId, validId, expired, readData, tokenHash, same, touch, IDLE_MS, hit, blocked, tooMany } from './_lib.js';

async function current(env, id) {
  return env.DB.prepare('SELECT data, auth, ver, updated FROM plans WHERE code = ?1').bind(id).first();
}
async function authorized(request, env, id) {
  if (!validId(id)) return null;
  const h = await tokenHash(request);
  if (!h) return null;
  const row = await current(env, id);
  if (!row || !same(row.auth, h)) return null;
  if (Date.now() - row.updated > IDLE_MS) { // 期限切れ（まだ掃除されていない）
    await env.DB.prepare('DELETE FROM plans WHERE code = ?1').bind(id).run();
    return null;
  }
  return row;
}

// 合言葉の間違い（見つからない）を数える。短時間に重なると、その通信元からは一定時間すべて止める
async function notFound(env, request) {
  await hit(env, request, 'fail');
  return json({ error: 'not_found' }, 404);
}

export async function onRequestGet({ params, request, env }) {
  const gone = await expired(env);
  if (gone) return gone;
  if (await blocked(env, request, 'fail')) return tooMany('fail');
  const id = normId(params.code);
  const row = await authorized(request, env, id);
  if (!row) return notFound(env, request);
  await touch(env, id, row.updated);
  return json({ data: JSON.parse(row.data), ver: row.ver, updated: row.updated });
}

export async function onRequestPut({ params, request, env }) {
  const gone = await expired(env);
  if (gone) return gone;
  if (await blocked(env, request, 'fail')) return tooMany('fail');
  const id = normId(params.code);
  if (!(await authorized(request, env, id))) return notFound(env, request);
  if (await hit(env, request, 'write')) return tooMany('write');
  const r = await readData(request);
  if (r.error) return json({ error: r.error }, 400);
  if (r.ver === null) return json({ error: 'no_ver' }, 400);
  const now = Date.now();
  const res = await env.DB.prepare('UPDATE plans SET data = ?1, ver = ver + 1, updated = ?2 WHERE code = ?3 AND ver = ?4')
    .bind(r.str, now, id, r.ver).run();
  if (res.meta && res.meta.changes === 1) return json({ ver: r.ver + 1, updated: now });
  const row = await current(env, id);
  if (!row) return json({ error: 'not_found' }, 404);
  return json({ error: 'conflict', data: JSON.parse(row.data), ver: row.ver, updated: row.updated }, 409);
}

export async function onRequestDelete({ params, request, env }) {
  const gone = await expired(env);
  if (gone) return gone;
  if (await blocked(env, request, 'fail')) return tooMany('fail');
  const id = normId(params.code);
  if (!(await authorized(request, env, id))) return notFound(env, request);
  if (await hit(env, request, 'write')) return tooMany('write');
  await env.DB.prepare('DELETE FROM plans WHERE code = ?1').bind(id).run();
  return json({ ok: true });
}
