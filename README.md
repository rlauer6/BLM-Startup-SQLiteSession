# Table of Contents

* [PUBLIC](#public)
* [SYNOPSIS](#synopsis)
* [DESCRIPTION](#description)
* [SEE ALSO](#see-also)
* [AUTHOR](#author)
# PUBLIC

BLM::Startup::SQLiteSession - Bedrock sessions using SQLite

# SYNOPSIS

- 1. Add a configuration object in Bedrock's startup configuration
path (typically `/var/www/bedrock/config.d/startup`):

        <object>
          <scalar name="binding">session</scalar>
          <scalar name="session">yes</scalar>
          <scalar name="module">BLM::Startup::SQLiteSession</scalar>
          <object name="config">
            <scalar name="data_source">dbi:SQLite:dbname=/var/lib/bedrock/bedrock.db</scalar>
            <scalar name="table_name">session</scalar>
            <scalar name="verbose">2</scalar>
            <scalar name="param">session</scalar>
            <scalar name="login_cookie_name">session_login</scalar>
            <scalar name="login_cookie_expiry_days">365</scalar>
            <scalar name="purge_user_after">30</scalar>
            <object name="cookie">
              <scalar name="path">/</scalar>
              <scalar name="expiry_secs">3600</scalar>
              <scalar name="domain"></scalar>
            </object>
          </object>
        </object>

- 2. Create a SQLite database

        sqlite3 /tmp/bedrock.db

- 3. Create a session table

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

    The `session` column must allow NULL. Existing databases created
    with a NOT NULL constraint must be migrated before using this version.
    Update the schema used by any database creation script as well.

    _Note: You can also use the included `bedrock-sqlite.pl` script._

        bedrock-sqlite.pl -d /var/lib/bedrock/bedrock.db -o www-data create

- 4. Restart Apache
- 5. Test your session
    - An anonymous session...

            <pre><trace --output $session></pre>

    - Register a user...

            <null $session.register('fflintstone', 'P3881e$', 'Fred', 'Flintstone', 'fflintstone@openbedrock.org')>

    - Login a user...

            <null $session.login($input.username, $input.password)>

    - Persist some data to your session...

            <null $session.set('foo', 'bar')>
            <null $session.set('input', $input)>

# DESCRIPTION

Class to provide the implementation for a SQLite based session manager.

Generally speaking, a SQLite based session manager is probably not
appropriate for a production environment, however when doing local
development, a SQLite session manager works well. You can start doing
local development with session management included by just installing
this plugin and following the steps in the ["SYNOPSIS"](#synopsis). No need to
rely on a database server to provide session manager.

# SEE ALSO

[BLM::Startup::SessionManager](https://metacpan.org/pod/BLM%3A%3AStartup%3A%3ASessionManager)

# AUTHOR

Rob Lauer - <rlauer@treasurersbriefcase.com>
