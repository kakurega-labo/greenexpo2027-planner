-- GREEN×EXPO 2027 予約手帳：共有データ用テーブル
CREATE TABLE IF NOT EXISTS plans (
  code    TEXT PRIMARY KEY,      -- 部屋ID（合言葉の前半8文字）
  data    TEXT NOT NULL,         -- 暗号化された計画（ブラウザで暗号化。サーバーでは読めない）
  auth    TEXT NOT NULL,         -- 読み書き用トークンのハッシュ（合言葉の鍵から作る。鍵そのものではない）
  ver     INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,      -- 作成日時（ミリ秒）
  updated INTEGER NOT NULL       -- 最終更新日時（ミリ秒）
);
