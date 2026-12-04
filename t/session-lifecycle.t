use strict;
use warnings;

use Test::More;
use DBI;
use English qw(-no_match_vars);
use BLM::Startup::SQLiteSession;

my $dbh = DBI->connect( 'dbi:SQLite:dbname=:memory:', q{}, q{}, { RaiseError => 1, PrintError => 0 } );
my $sql = BLM::Startup::SQLiteSession->sql_statements;
$dbh->do(
  q{
  create table session (
    id integer primary key, session text default null,
    login_cookie text not null default '', username text not null default '',
    password text, firstname text, lastname text, email text, prefs text,
    added text, updated text, expires text
  )
}
);
BLM::Startup::SQLiteSession::create_encrypt_function($dbh);

sub run_sql {
  my ( $name, %args ) = @_;
  my $spec = $sql->{$name};
  my $sth  = $dbh->prepare( sprintf $spec->{sql}, 'session' );
  $sth->execute( @args{ @{ $spec->{args} } } );
  return $sth;
}

sub field {
  my ( $name, $id ) = @_;
  my ($value) = $dbh->selectrow_array( "select $name from session where id = ?", undef, $id );
  return $value;
}

sub fixture {
  $dbh->do('delete from session');
  $dbh->do(
    q{
    insert into session (id, username, session, prefs, expires, login_cookie, password) values
      (1, 'fred', 'fred-token', 'fred-prefs', datetime('now', '+1 day'), 'remembered', encrypt('secret')),
      (2, '', 'anon-token', 'anon-prefs', datetime('now', '+1 day'), '', null),
      (3, 'wilma', 'old-token', 'wilma-prefs', datetime('now', '-1 day'), '', null),
      (4, '', 'old-anon', 'old-prefs', datetime('now', '-1 day'), '', null),
      (5, 'barney', null, 'barney-prefs', datetime('now', '-1 day'), '', null),
      (6, 'betty', '', 'betty-prefs', datetime('now', '-1 day'), '', null)
  }
  );
  return;
}

subtest 'invalidation and no resurrection' => sub {
  fixture();
  run_sql( 'LOGOUT_USER', username => 'fred', session => 'stale-token' );
  is field( 'session', 1 ), 'fred-token', 'stale logout preserves current token';
  ok run_sql( 'FETCH_SESSION', session => 'fred-token' )->fetchrow_arrayref, 'current session still active';
  run_sql( 'LOGOUT_USER', username => 'fred', session => 'fred-token' );
  is field( 'session', 1 ), 'fred-token', 'logout retains directory identifier';
  ok !run_sql( 'FETCH_SESSION', session => 'fred-token' )->fetchrow_arrayref, 'logged out session cannot be fetched';
  run_sql( 'STORE_SESSION_UPDATE', session => 'fred-token', expires => 3600, prefs => 'wrong' );
  is field( 'prefs', 1 ), 'fred-prefs', 'expired session cannot overwrite preferences';
  ok !run_sql( 'FETCH_SESSION', session => 'fred-token' )->fetchrow_arrayref, 'expired session cannot be renewed';
  run_sql( 'KILL_SESSION', session => 'fred-token' );
  is field( 'username', 1 ), 'fred', 'kill preserves account';
  run_sql( 'LOGOUT_ANON', session => 'anon-token' );
  is field( 'session', 2 ), 'anon-token', 'anonymous logout retains identifier';
  ok !run_sql( 'FETCH_SESSION', session => 'anon-token' )->fetchrow_arrayref, 'anonymous logout expires session';
  run_sql( 'STORE_SESSION_UPDATE', session => 'anon-token', expires => 3600, prefs => 'wrong' );
  ok !run_sql( 'FETCH_SESSION', session => 'anon-token' )->fetchrow_arrayref, 'anonymous session cannot be resurrected';
};

subtest 'cleanup' => sub {
  fixture();
  run_sql( 'KILL_SESSION', session => 'fred-token' );
  is field( 'username', 1 ), 'fred', 'killing active registered session preserves account';
  my $ids = run_sql('FETCH_EXPIRED_SESSIONS')->fetchall_arrayref;
  is_deeply [ sort map { $_->[0] } @{$ids} ], [qw(fred-token old-anon old-token)], 'only assigned expired tokens enumerated';
  my $expired = field( 'expires', 3 );
  run_sql('LOGIN_SESSION_CLEANUP');
  is field( 'session', 3 ), undef,         'expired account token cleared';
  is field( 'expires', 3 ), $expired,      'expiration retained';
  is field( 'prefs',   3 ), 'wilma-prefs', 'preferences retained';
  is field( 'session', 6 ), undef,         'legacy empty token normalized';
  is field( 'session', 4 ), 'old-anon',    'account cleanup does not touch anonymous rows';
  is 0 + run_sql('LOGIN_SESSION_CLEANUP')->rows, 0, 'repeated cleanup does not update accounts';
  run_sql('SESSION_CLEANUP');
  is field( 'id',       4 ), undef,        'expired anonymous row removed';
  is field( 'session',  2 ), 'anon-token', 'active anonymous row retained';
  is field( 'username', 1 ), 'fred',       'registered account retained';

  fixture();
  run_sql('LOGIN_SESSION_SANITIZE');
  is field( 'prefs',   3 ), undef,          'sanitize clears preferences';
  is field( 'session', 3 ), undef,          'sanitize clears identifier';
  is field( 'prefs',   5 ), 'barney-prefs', 'already cleaned account left alone';
  is field( 'prefs',   1 ), 'fred-prefs',   'active account left alone';
};

subtest 'temporary sessions and login row layout' => sub {
  fixture();
  my $row = run_sql( 'FETCH_LOGIN_SESSION_BY_USERNAME', username => 'fred' )->fetchrow_arrayref;
  is $row->[5], 'fred-token', 'recycling uses active identifier';
  ok !run_sql( 'FETCH_LOGIN_SESSION_BY_USERNAME', username => 'wilma' )->fetchrow_arrayref, 'expired identifier not recycled';
  run_sql( 'STORE_TEMP_LOGIN_SESSION', session => 'temporary', expires => 900, username => 'fred' );
  is field( 'prefs',        1 ), 'fred-prefs', 'temporary session preserves preferences';
  is field( 'login_cookie', 1 ), q{},          'remembered login cleared';
  ok run_sql( 'FETCH_SESSION', session => 'temporary' )->fetchrow_arrayref, 'temporary session active';
  {

    package Local::SQLiteSession;
    use parent -norequire, 'BLM::Startup::SQLiteSession';
    sub do_select { return main::run_sql( $_[1], @_[ 2 .. $#_ ] )->fetchrow_arrayref; }
    sub do_sql    { return main::run_sql( $_[1], @_[ 2 .. $#_ ] )->rows; }
  }

  my $obj = bless {}, 'Local::SQLiteSession';

  SKIP: {
    eval {
      require Crypt::Argon2;
      Crypt::Argon2->VERSION('0.031');
    };

    skip 'Crypt::Argon2 >= 0.031 required', 4
      if $EVAL_ERROR;

    my $login = $obj->LOGIN( username => 'fred', password => 'secret' );
    is scalar @{$login}, 6,           'common login row shape';
    is $login->[5],      'temporary', 'previous session identifier, not password hash';
    like field( 'password', 1 ), qr/^\$argon2id\$/, 'legacy password upgraded';
    eval { $obj->LOGIN( username => 'fred', password => 'bad' ); };
    ok $@, 'incorrect password rejected';
  }

  my $users = run_sql('LOOKUP_USERS');
  my $names = $users->{NAME_lc};
  ok !grep( {/^(?:password|session|login_cookie|prefs)$/} @{$names} ), 'new lookup excludes sensitive fields';
};

$dbh->disconnect;
done_testing;

1;
