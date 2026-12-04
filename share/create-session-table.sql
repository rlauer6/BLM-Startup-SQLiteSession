CREATE TABLE IF NOT EXISTS session
 (
  id           integer primary key autoincrement not null,
  session      varchar(50)  default null,
  login_cookie varchar(50)  not null default '',
  username     varchar(50)  not null default '',
  password     varchar(255) default null,
  firstname    varchar(30)  default null,
  lastname     varchar(50)  default null,
  email        varchar(100) default null,
  prefs        text,
  updated      timestamp    not null default current_timestamp,
  added        datetime     default null,
  expires      datetime     default null
);

CREATE UNIQUE INDEX IF NOT EXISTS session_session_uq
  ON session (session);

CREATE UNIQUE INDEX IF NOT EXISTS session_username_uq
  ON session (username)
  WHERE username <> '';

CREATE UNIQUE INDEX IF NOT EXISTS session_login_cookie_uq
  ON session (login_cookie)
  WHERE login_cookie <> '';

CREATE INDEX IF NOT EXISTS session_expires_idx
  ON session (expires);

CREATE TRIGGER IF NOT EXISTS session_updates AFTER UPDATE ON session
  BEGIN
    UPDATE session SET updated=CURRENT_TIMESTAMP where rowid=new.rowid;
  END;

CREATE VIEW IF NOT EXISTS v_active_sessions AS
  SELECT id, session, username, expires
    FROM session
    WHERE expires > datetime('now') AND username <> '';

CREATE VIEW IF NOT EXISTS v_expired_sessions AS
  SELECT id, session, username, expires
    FROM session
    WHERE expires <= datetime('now');

