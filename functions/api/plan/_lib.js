// 共有データ（合言葉）の共通処理
//
// 合言葉は「部屋ID（8文字）」＋「鍵（12文字）」でできています。
// サーバーに届くのは部屋IDと、ブラウザで暗号化（AES-GCM）された中身だけです。
// 鍵はブラウザの外に出ないので、サーバーやデータベースの管理者にも中身は読めません。
//
// 2027年12月31日 23:59:59（日本時間）を過ぎたら、すべての共有データを削除して受け付けを終了します。
export const EXPIRES_AT = Date.parse('2027-12-31T23:59:59+09:00');
export const MAX_CT = 96 * 1024; // 暗号文（Base64）の上限
// 120日間、だれも開かず編集もしなかった計画は削除する（容量の節約）
export const IDLE_MS = 120 * 24 * 60 * 60 * 1000;
const TOUCH_MS = 3 * 24 * 60 * 60 * 1000; // 開いたときの「最終利用日時」の更新は3日に1回まで（書き込み回数の節約）

export async function sweep(env, now = Date.now()) {
  try { await env.DB.prepare('DELETE FROM plans WHERE updated < ?1').bind(now - IDLE_MS).run(); } catch (e) {}
}
export async function touch(env, id, updated, now = Date.now()) {
  if (now - updated < TOUCH_MS) return;
  try { await env.DB.prepare('UPDATE plans SET updated = ?1 WHERE code = ?2').bind(now, id).run(); } catch (e) {}
}
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

export const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });

export function newId() {
  const out = [];
  while (out.length < 8) {
    for (const b of crypto.getRandomValues(new Uint8Array(16))) {
      if (b < 248 && out.length < 8) out.push(ALPHABET[b % 31]);
    }
  }
  return out.join('');
}

export const normId = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
export const validId = c => /^[A-HJ-NP-Z2-9]{8}$/.test(c);

// 期限切れなら全データを削除して 410 を返す
export async function expired(env) {
  if (Date.now() <= EXPIRES_AT) return null;
  try { await env.DB.prepare('DELETE FROM plans').run(); } catch (e) {}
  return json({ error: 'expired', message: '共有データは2027年12月31日で終了しました' }, 410);
}

// 読み書きには、合言葉の鍵から作ったトークンが必要（部屋IDだけでは読めないし、上書きも削除もできない）
// サーバーにはトークンそのものではなく、そのハッシュだけを保存する
export async function tokenHash(request) {
  const t = request.headers.get('x-plan-token') || '';
  if (!/^[0-9a-f]{64}$/.test(t)) return null;
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('gx27-auth-store:' + t));
  return Array.from(new Uint8Array(d), b => b.toString(16).padStart(2, '0')).join('');
}
export function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

// 受け取った暗号文の形と大きさだけを確認する（中身は読めないし、読まない）
export async function readData(request) {
  const text = await request.text();
  if (text.length > MAX_CT + 1024) return { error: 'too_large' };
  let body;
  try { body = JSON.parse(text); } catch (e) { return { error: 'bad_json' }; }
  const d = body && body.data;
  if (!d || d.v !== 1 || typeof d.iv !== 'string' || typeof d.ct !== 'string') return { error: 'bad_shape' };
  if (d.iv.length !== 16 || !B64.test(d.iv) || !B64.test(d.ct)) return { error: 'bad_shape' };
  if (d.ct.length > MAX_CT) return { error: 'too_large' };
  return { str: JSON.stringify({ v: 1, iv: d.iv, ct: d.ct }), ver: Number.isInteger(body.ver) ? body.ver : null };
}
