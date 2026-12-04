use strict;
use warnings;
use Test::More;
use English qw(-no_match_vars);
use BLM::Startup::SQLSession;
use Bedrock::Password;
use BLM::Startup::SQLiteSession;

{
  package Local::PasswordChange;
  use parent -norequire, 'BLM::Startup::SQLSession';
  sub do_sql {
    my ( $self, $name, %args ) = @_;
    $self->{call} = [ $name, \%args ];
    return $self->{rows};
  }
}

subtest 'password update' => sub {
  eval { require Crypt::Argon2; Crypt::Argon2->VERSION('0.031'); };
  plan skip_all => 'Crypt::Argon2 >= 0.031 required' if $EVAL_ERROR;
  my $obj = bless { rows => 1 }, 'Local::PasswordChange';
  my %args = ( username => 'fred', session => 'token', password => [ 'new secret', 'old secret' ] );
  is( $obj->UPDATE_LOGIN_PASSWORD(%args), 1, 'updated' );
  my ( $name, $bind ) = @{ $obj->{call} };
  is( $name, 'UPDATE_LOGIN_PASSWORD', 'update operation' );
  like( $bind->{password}, qr/^\$argon2id\$/, 'encoded hash' );
  ok( Bedrock::Password->verify_password( 'new secret', $bind->{password} ), 'new password verifies' );
  is_deeply( $bind, { %args, password => $bind->{password} }, 'other arguments retained' );
  $obj->{rows} = '0E0';
  eval { $obj->UPDATE_LOGIN_PASSWORD(%args); };
  like( $EVAL_ERROR, qr/Cannot change password/, 'no matching active session rejected' );
};

subtest 'hash failure' => sub {
  no warnings qw(redefine once);
  local *Bedrock::Password::hash_password = sub { die "hash failure\n"; };
  my $obj = bless {}, 'Local::PasswordChange';
  eval { $obj->UPDATE_LOGIN_PASSWORD(password => ['new']); };
  like( $EVAL_ERROR, qr/hash failure/, 'hash failure propagated' );
  ok( !exists $obj->{call}, 'no SQL executed' );
};

foreach my $class (qw(BLM::Startup::SQLiteSession)) {
  my $spec = $class->sql_statements->{UPDATE_LOGIN_PASSWORD};
  is_deeply( $spec->{args}, [qw(password username session)], "$class bind contract" );
  unlike( $spec->{sql}, qr/\b(?:crypt|encrypt|sha2)\s*\(/i, "$class stores hash unchanged" );
  like( $spec->{sql}, qr/where username = \? and session = \? and expires > /i, "$class requires active session" );
}

done_testing;
1;
