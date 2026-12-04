use strict;
use warnings;
use Test::More;
use English qw(-no_match_vars);
use DBI;
use BLM::Startup::SQLiteSession;

my $sql = BLM::Startup::SQLiteSession->sql_statements;
is_deeply $sql->{REGISTER}->{args}, [qw(username password firstname lastname email)], 'registration binds';
my $dbh = DBI->connect('dbi:SQLite:dbname=:memory:', q{}, q{}, { RaiseError => 1, PrintError => 0 });
$dbh->do(q{create table session (username text unique, password text, firstname text, lastname text, email text, added text, prefs text, session text)});

{
  package Local::RegisterSQLite;
  use parent -norequire, 'BLM::Startup::SQLiteSession';
  sub do_select {
    my ( $self, $name, %args ) = @_;
    my $spec = $self->{sql}->{$name};
    return $self->{dbh}->selectrow_arrayref(sprintf($spec->{sql}, 'session'), undef, @args{ @{ $spec->{args} } });
  }
  sub do_sql {
    my ( $self, $name, %args ) = @_;
    my $spec = $self->{sql}->{$name};
    return $self->{dbh}->do(sprintf($spec->{sql}, 'session'), undef, @args{ @{ $spec->{args} } });
  }
}

subtest 'registration' => sub {
  eval { require Crypt::Argon2; Crypt::Argon2->VERSION('0.031'); };
  plan skip_all => 'Crypt::Argon2 >= 0.031 required' if $EVAL_ERROR;
  my $obj = bless { dbh => $dbh, sql => $sql }, 'Local::RegisterSQLite';
  my %args = (username => 'fred', password => 'secret', firstname => 'Fred', lastname => 'Flintstone', email => 'fred@example.com');
  is $obj->REGISTER(%args), 1, 'registered without SQLite encrypt function';
  my ($hash) = $dbh->selectrow_array('select password from session where username = ?', undef, 'fred');
  like $hash, qr/^\$argon2id\$/, 'stored Argon2id';
  is_deeply $obj->LOGIN(username => 'fred', password => 'secret'), [ @args{qw(username firstname lastname email)}, undef, undef ], 'new account authenticates';
  eval { $obj->REGISTER(%args); };
  ok $EVAL_ERROR, 'duplicate rejected';
};

$dbh->disconnect;
done_testing;
1;
