-- 教材用の架空データ。実在の組織・人物・患者とは関係ありません。

CREATE ROLE vault_app LOGIN PASSWORD 'vault_app_demo_pass';

CREATE TABLE lab_orgs (
    org_id       INTEGER PRIMARY KEY,
    org_code     TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL
);

CREATE TABLE lab_users (
    user_id      INTEGER PRIMARY KEY,
    org_id       INTEGER NOT NULL REFERENCES lab_orgs(org_id),
    display_name TEXT NOT NULL,
    email        TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('staff', 'security')),
    session_tag  TEXT NOT NULL UNIQUE
);

-- share_scope:
--   private          … 所有組織の利用者だけ
--   named            … 所有組織の利用者と lab_file_grants に登録した利用者
--   anyone_with_link … 上に加えて、/s/{link_id} を知っていればログインなしで誰でも
CREATE TABLE lab_files (
    file_id        TEXT PRIMARY KEY,
    org_id         INTEGER NOT NULL REFERENCES lab_orgs(org_id),
    owner_user_id  INTEGER NOT NULL REFERENCES lab_users(user_id),
    name           TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('public', 'internal', 'confidential')),
    share_scope    TEXT NOT NULL CHECK (share_scope IN ('private', 'named', 'anyone_with_link')),
    link_id        TEXT NOT NULL UNIQUE,
    content        TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_file_grants (
    file_id TEXT NOT NULL REFERENCES lab_files(file_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES lab_users(user_id),
    PRIMARY KEY (file_id, user_id)
);

CREATE TABLE lab_notifications (
    notification_id BIGSERIAL PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES lab_users(user_id),
    kind            TEXT NOT NULL,
    file_id         TEXT NULL,
    message         TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ファイルの取得の記録（誰が・どの経路で・どのファイルを・許可か拒否か）。中身は記録しない
CREATE TABLE access_logs (
    log_id        BIGSERIAL PRIMARY KEY,
    logged_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id INTEGER NULL,
    channel       TEXT NOT NULL,
    file_id       TEXT NULL,
    decision      TEXT NOT NULL,
    http_status   INTEGER NOT NULL,
    client_addr   TEXT NULL
);

INSERT INTO lab_orgs (org_id, org_code, display_name) VALUES
    (1, 'demo_imaging_vendor', 'サンプル画像診断サービス（架空の委託先）'),
    (2, 'demo_clinic',         'サンプル総合病院（架空の委託元）'),
    (3, 'demo_other_org',      'サンプル商事（同じ保管サービスを使う架空の第三者）');

INSERT INTO lab_users (user_id, org_id, display_name, email, role, session_tag) VALUES
    (1, 1, '佐藤 花子', 'hanako.sato@example.invalid',   'staff',    'tok_vendor_staff'),
    (2, 1, '鈴木 一郎', 'ichiro.suzuki@example.invalid', 'security', 'tok_vendor_security'),
    (3, 2, '伊藤 美咲', 'misaki.ito@example.invalid',    'staff',    'tok_clinic_staff'),
    (4, 3, '渡辺 健太', 'kenta.watanabe@example.invalid','staff',    'tok_outsider');

-- 委託先が保管した患者管理データ（架空）。共有範囲が「リンクを知る全員」になっている
INSERT INTO lab_files (file_id, org_id, owner_user_id, name, classification, share_scope, link_id, content) VALUES
    ('vf_seed_patient', 1, 1, 'patient_list_2021Q1.csv', 'confidential', 'anyone_with_link', 'lk_seedpatient0001',
     E'# 架空データ（演習用）\n患者ID,氏名（カタカナ）,撮影日,撮影種別,部位,部位数\nP-000101,ヤマダ タロウ,2021-02-05,CT,胸部,1\nP-000102,タナカ ジロウ,2021-02-18,MRI,頭部,1\nP-000103,コバヤシ ユキ,2021-03-09,RI,全身,2\n'),
    ('vf_seed_brochure', 1, 1, 'service_overview.txt', 'public', 'anyone_with_link', 'lk_seedbrochure0001',
     E'サンプル画像診断サービス 公開用の案内（架空）\n所在地：東京都サンプル区\n'),
    ('vf_seed_vendor_memo', 1, 2, 'internal_procedure.txt', 'internal', 'private', 'lk_seedvendormemo0001',
     E'社内向け手順メモ（架空）\n'),
    ('vf_seed_other_memo', 3, 4, 'other_org_note.txt', 'internal', 'private', 'lk_seedothermemo0001',
     E'第三者組織の社内メモ（架空）\n');

-- 委託元の担当者は患者管理データを読める（共有先として登録）
INSERT INTO lab_file_grants (file_id, user_id) VALUES ('vf_seed_patient', 3);

INSERT INTO lab_notifications (user_id, kind, file_id, message)
SELECT user_id, 'welcome', NULL, 'Lab File Vault（架空）へようこそ' FROM lab_users;

GRANT USAGE ON SCHEMA public TO vault_app;
GRANT SELECT ON lab_orgs, lab_users TO vault_app;
GRANT SELECT, INSERT, UPDATE ON lab_files TO vault_app;
GRANT SELECT, INSERT, DELETE ON lab_file_grants TO vault_app;
GRANT SELECT, INSERT ON lab_notifications TO vault_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON access_logs TO vault_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO vault_app;
